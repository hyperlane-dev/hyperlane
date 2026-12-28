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
                    map: HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
                    order: VecDeque::with_capacity(GRAPHQL_AST_SHARD_MAX_ENTRIES),
                }),
            }));
        Self {
            cache_id: NEXT_GRAPHQL_CACHE_ID.fetch_add(1, Ordering::Relaxed),
            shards,
        }
    }

    /// Inserts a parsed operation into `shard_idx`, returning any entry already cached under `query`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Target shard index.
    /// - `&str` - Raw GraphQL query document text.
    /// - `Arc<CachedOperation>` - Newly parsed operation template.
    ///
    /// # Returns
    ///
    /// - `Arc<CachedOperation>` - Existing cached entry if another caller won the race, else `parsed`.
    #[inline]
    pub(crate) fn insert_cached_operation(
        &self,
        shard_idx: usize,
        query: &str,
        parsed: Arc<CachedOperation>,
    ) -> Arc<CachedOperation> {
        let Self { shards, .. } = self;
        let shard: &AstCacheShard = &shards[shard_idx];
        if let Ok(mut guard) = shard.state.write() {
            let state: &mut RwLockWriteGuard<'_, AstCacheShardState> = &mut guard;
            let AstCacheShardState { map, order } = &mut **state;
            if let Some(existing) = map.get(query) {
                return Arc::clone(existing);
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
        parsed
    }

    /// Outlined cold path handling L1 AST cache misses via sharded L2 lookup or parsing.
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
    #[cold]
    #[inline(never)]
    pub(crate) fn get_or_parse_l1_miss(
        &self,
        query: &str,
        max_depth: usize,
        max_fields: usize,
    ) -> Result<Arc<CachedOperation>, String> {
        let Self { cache_id, shards } = self;
        let shard_idx: usize = graphql_query_shard_index(query);
        let shard: &AstCacheShard = &shards[shard_idx];
        let op: Arc<CachedOperation> = if let Ok(guard) = shard.state.read()
            && let Some(hit) = guard.map.get(query)
        {
            Arc::clone(hit)
        } else {
            let parsed: Arc<CachedOperation> =
                Arc::new(parse_cached_graphql_document(query, max_depth, max_fields)?);
            self.insert_cached_operation(shard_idx, query, parsed)
        };
        GRAPHQL_AST_L1_CACHE.with(|cell: &RefCell<GraphqlAstL1Cache>| {
            let mut cache: RefMut<'_, GraphqlAstL1Cache> = cell.borrow_mut();
            let slot: usize = cache.next_slot;
            cache.next_slot = (slot + 1) & (GRAPHQL_AST_L1_SLOTS - 1);
            cache.slots[slot] = Some(GraphqlAstL1Entry {
                cache_id: *cache_id,
                max_depth,
                max_fields,
                query: query.to_owned(),
                op: Arc::clone(&op),
            });
        });
        Ok(op)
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
        let Self { cache_id, .. } = self;
        let l1_hit: Option<Arc<CachedOperation>> =
            GRAPHQL_AST_L1_CACHE.with(|cell: &RefCell<GraphqlAstL1Cache>| {
                let cache: Ref<'_, GraphqlAstL1Cache> = cell.borrow();
                for entry in cache.slots.iter().flatten() {
                    if entry.cache_id == *cache_id
                        && entry.max_depth == max_depth
                        && entry.max_fields == max_fields
                        && entry.query.len() == query.len()
                        && entry.query.as_str() == query
                    {
                        return Some(Arc::clone(&entry.op));
                    }
                }
                None
            });
        if let Some(hit) = l1_hit {
            return Ok(hit);
        }
        self.get_or_parse_l1_miss(query, max_depth, max_fields)
    }
}

/// Schema registration and GraphQL execution engine for [`GraphqlPlugin`].
impl GraphqlPlugin {
    /// Parses a GraphQL operation document into a [`ParsedOperation`] with DoS depth and complexity limits.
    ///
    /// # Arguments
    ///
    /// - `&str` - GraphQL query document string.
    /// - `&Map<String, Value>` - Request variables map.
    /// - `usize` - Maximum nesting depth.
    /// - `usize` - Maximum total field selections.
    ///
    /// # Returns
    ///
    /// - `Result<ParsedOperation, String>` - Parsed operation AST or error message.
    pub fn parse_graphql_document(
        query: &str,
        vars: &Map<String, Value>,
        max_depth: usize,
        max_fields: usize,
    ) -> Result<ParsedOperation, String> {
        let builder: DirectGraphqlBuilder<'_> = DirectGraphqlBuilder { vars };
        parse_document_with(&builder, query, max_depth, max_fields)
    }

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
            small_queries: Vec::new(),
            small_mutations: Vec::new(),
            queries: HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
            mutations: HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
            ast_cache: GraphqlAstCache::new(),
        }
    }

    /// Inserts a boxed root `Query` resolver into the small-linear and hash tables.
    ///
    /// # Arguments
    ///
    /// - `String` - Field name.
    /// - `Arc<dyn GraphqlResolver>` - Boxed resolver implementation.
    fn insert_query_resolver(&mut self, key: String, boxed: Arc<dyn GraphqlResolver>) {
        let Self {
            small_queries,
            queries,
            ..
        } = self;
        let _: Option<Arc<dyn GraphqlResolver>> = queries.insert(key.clone(), Arc::clone(&boxed));
        if queries.len() <= GRAPHQL_SMALL_RESOLVER_LIMIT {
            if let Some((_, slot)) = small_queries
                .iter_mut()
                .find(|(existing, _): &&mut (String, Arc<dyn GraphqlResolver>)| existing == &key)
            {
                *slot = boxed;
            } else {
                small_queries.push((key, boxed));
            }
        } else {
            small_queries.clear();
        }
    }

    /// Inserts a boxed root `Mutation` resolver into the small-linear and hash tables.
    ///
    /// # Arguments
    ///
    /// - `String` - Field name.
    /// - `Arc<dyn GraphqlResolver>` - Boxed resolver implementation.
    fn insert_mutation_resolver(&mut self, key: String, boxed: Arc<dyn GraphqlResolver>) {
        let Self {
            small_mutations,
            mutations,
            ..
        } = self;
        let _: Option<Arc<dyn GraphqlResolver>> = mutations.insert(key.clone(), Arc::clone(&boxed));
        if mutations.len() <= GRAPHQL_SMALL_RESOLVER_LIMIT {
            if let Some((_, slot)) = small_mutations
                .iter_mut()
                .find(|(existing, _): &&mut (String, Arc<dyn GraphqlResolver>)| existing == &key)
            {
                *slot = boxed;
            } else {
                small_mutations.push((key, boxed));
            }
        } else {
            small_mutations.clear();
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
        let key: String = field_name.into();
        let boxed: Arc<dyn GraphqlResolver> = Arc::new(FnGraphqlResolver { func: resolver });
        self.insert_query_resolver(key, boxed);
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
        let key: String = field_name.into();
        let boxed: Arc<dyn GraphqlResolver> = Arc::new(FnGraphqlResolver { func: resolver });
        self.insert_mutation_resolver(key, boxed);
        self
    }

    /// Looks up a root resolver for `(kind, field_name)` via linear scan on compact schemas or `XxHash3_64` otherwise.
    ///
    /// # Arguments
    ///
    /// - `OperationKind` - Operation kind (`Query` or `Mutation`).
    /// - `&str` - Schema field name.
    ///
    /// # Returns
    ///
    /// - `Option<&Arc<dyn GraphqlResolver>>` - Registered resolver if found.
    #[inline(always)]
    fn find_resolver(&self, kind: OperationKind, name: &str) -> Option<&Arc<dyn GraphqlResolver>> {
        let Self {
            small_queries,
            small_mutations,
            queries,
            mutations,
            ..
        } = self;
        match kind {
            OperationKind::Query => {
                if !small_queries.is_empty() {
                    let nlen: usize = name.len();
                    for (k, r) in small_queries {
                        if k.len() == nlen && k.as_str() == name {
                            return Some(r);
                        }
                    }
                    return None;
                }
                queries.get(name)
            }
            OperationKind::Mutation => {
                if !small_mutations.is_empty() {
                    let nlen: usize = name.len();
                    for (k, r) in small_mutations {
                        if k.len() == nlen && k.as_str() == name {
                            return Some(r);
                        }
                    }
                    return None;
                }
                mutations.get(name)
            }
        }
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
            config, ast_cache, ..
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
        let mut data_map: Map<String, Value> = Map::with_capacity(op.selections.len());
        let mut errors: Vec<GraphqlError> = Vec::new();
        for sel in &op.selections {
            let out_key: String = sel.response_key.clone();
            if let Some(resolver) = self.find_resolver(op.kind, sel.name.as_str()) {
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

    /// Executes a GraphQL query and writes its JSON response directly into `out`.
    ///
    /// Uses a zero-map direct JSON streaming path for all single-field and multi-field
    /// operations with distinct response keys, avoiding `serde_json::Map` and `GraphqlResponse`
    /// allocations across both root fields and projected sub-selections.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw GraphQL query text.
    /// - `Arc<Map<String, Value>>` - Shared top-level variables map.
    /// - `bool` - Whether mutations are permitted.
    /// - `&mut Vec<u8>` - Destination JSON output buffer.
    #[inline]
    pub(crate) fn execute_and_write_json(
        &self,
        query: &str,
        vars: Arc<Map<String, Value>>,
        allow_mutation: bool,
        out: &mut Vec<u8>,
    ) {
        let Self {
            config, ast_cache, ..
        } = self;
        if query.len() <= config.get_max_query_bytes()
            && let Ok(op) =
                ast_cache.get_or_parse(query, config.get_max_depth(), config.get_max_fields())
            && (op.kind != OperationKind::Mutation || allow_mutation)
            && !op.selections.is_empty()
            && op.has_unique_response_keys
        {
            let mut errors: Vec<GraphqlError> = Vec::new();
            out.extend_from_slice(GRAPHQL_DATA_OPEN);
            for (idx, sel) in op.selections.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(&sel.key_json_prefix);
                if let Some(resolver) = self.find_resolver(op.kind, sel.name.as_str()) {
                    let arguments: Arc<BTreeMap<String, Value>> =
                        if sel.dynamic_arguments.is_empty() {
                            Arc::clone(&sel.static_arguments)
                        } else {
                            let mut resolved: BTreeMap<String, Value> = BTreeMap::new();
                            for (arg_k, arg_v) in &sel.dynamic_arguments {
                                let _: Option<Value> = resolved
                                    .insert(arg_k.clone(), resolve_cached_arg(arg_v, &vars));
                            }
                            Arc::new(resolved)
                        };
                    let args: GraphqlFieldArgs = GraphqlFieldArgs {
                        arguments,
                        variables: Arc::clone(&vars),
                    };
                    match resolver.resolve(&args) {
                        Ok(val) => {
                            write_projected_json(
                                val,
                                &sel.sub_fields,
                                sel.has_duplicate_sub_names,
                                sel.has_unique_sub_response_keys,
                                out,
                            );
                        }
                        Err(msg) => {
                            out.extend_from_slice(GRAPHQL_VALUE_NULL);
                            errors.push(GraphqlError { message: msg });
                        }
                    }
                } else {
                    out.extend_from_slice(GRAPHQL_VALUE_NULL);
                    errors.push(GraphqlError {
                        message: format!("unknown GraphQL field: {}", sel.name),
                    });
                }
            }
            if errors.is_empty() {
                out.extend_from_slice(GRAPHQL_SINGLE_DATA_SUFFIX);
            } else {
                out.push(b'}');
                out.extend_from_slice(GRAPHQL_ERRORS_KEY);
                let _: Result<(), Error> = to_writer(&mut *out, &errors);
                out.push(b'}');
            }
            return;
        }
        let resp: GraphqlResponse = self.execute_with_shared_vars(query, vars, allow_mutation);
        let _: Result<(), Error> = to_writer(out, &resp);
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
        let mut out: Vec<u8> = Vec::with_capacity(GRAPHQL_JSON_INITIAL_CAP);
        let status: HttpStatus = self.handle_http_request_into(request, &mut out);
        (status, out)
    }

    /// Executes an incoming HTTP [`Request`] and appends its JSON response directly into `wire`.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    /// - `&mut Vec<u8>` - Destination wire buffer positioned after header headroom.
    ///
    /// # Returns
    ///
    /// - `HttpStatus` - HTTP response status code.
    #[inline]
    pub(crate) fn handle_http_request_into(
        &self,
        request: &Request,
        wire: &mut Vec<u8>,
    ) -> HttpStatus {
        let Self { config, .. } = self;
        let method: &Method = request.get_method();
        if method.is_post() {
            let body: &[u8] = request.get_body();
            let first_ws: usize = skip_json_ws(body, 0);
            if first_ws < body.len() && body[first_ws] == b'[' {
                if let Some(fast_batch) = try_extract_fast_graphql_batch(body) {
                    let empty_vars: Arc<Map<String, Value>> = empty_graphql_vars();
                    wire.push(b'[');
                    for (idx, (q, vars_opt)) in fast_batch.into_iter().enumerate() {
                        if idx > 0 {
                            wire.push(b',');
                        }
                        let shared_vars: Arc<Map<String, Value>> = match vars_opt {
                            Some(map) => Arc::new(map),
                            None => Arc::clone(&empty_vars),
                        };
                        self.execute_and_write_json(q, shared_vars, true, wire);
                    }
                    wire.push(b']');
                    return HttpStatus::Ok;
                }
                let batch_reqs: Vec<GraphqlRequest> = match from_slice(body) {
                    Ok(parsed) => parsed,
                    Err(_) => {
                        wire.extend_from_slice(JSON_ERR_INVALID_JSON);
                        return HttpStatus::BadRequest;
                    }
                };
                if batch_reqs.is_empty() {
                    wire.extend_from_slice(JSON_ERR_INVALID_JSON);
                    return HttpStatus::BadRequest;
                }
                wire.push(b'[');
                for (idx, gql_req) in batch_reqs.into_iter().enumerate() {
                    if idx > 0 {
                        wire.push(b',');
                    }
                    let GraphqlRequest {
                        query, variables, ..
                    } = gql_req;
                    let shared_vars: Arc<Map<String, Value>> = if variables.is_empty() {
                        empty_graphql_vars()
                    } else {
                        Arc::new(variables)
                    };
                    self.execute_and_write_json(&query, shared_vars, true, wire);
                }
                wire.push(b']');
                return HttpStatus::Ok;
            }
            if let Some((fast_query, vars_opt)) = try_extract_fast_graphql_post(body) {
                let shared_vars: Arc<Map<String, Value>> = match vars_opt {
                    Some(map) => Arc::new(map),
                    None => empty_graphql_vars(),
                };
                self.execute_and_write_json(fast_query, shared_vars, true, wire);
                return HttpStatus::Ok;
            }
            let gql_req: GraphqlRequest = match from_slice(body) {
                Ok(parsed) => parsed,
                Err(_) => {
                    wire.extend_from_slice(JSON_ERR_INVALID_JSON);
                    return HttpStatus::BadRequest;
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
            self.execute_and_write_json(&query, shared_vars, true, wire);
            HttpStatus::Ok
        } else if method.is_get() && config.get_allow_get() {
            let Some(query_val) = find_query_param(request.get_querys()) else {
                wire.extend_from_slice(JSON_ERR_MISSING_QUERY);
                return HttpStatus::BadRequest;
            };
            self.execute_and_write_json(query_val, empty_graphql_vars(), false, wire);
            HttpStatus::Ok
        } else {
            wire.extend_from_slice(JSON_ERR_METHOD_NOT_ALLOWED);
            HttpStatus::MethodNotAllowed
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
        if ctx.get_request().get_version().is_http1_1() && !ctx.get_request().get_method().is_head()
        {
            let mut wire: Vec<u8> = take_graphql_wire_buf();
            let status: HttpStatus = plugin.handle_http_request_into(ctx.get_request(), &mut wire);
            let start: usize = finalize_graphql_http11_wire(status, &mut wire);
            let _: Result<(), ResponseError> = stream.try_send(&wire[start..]).await;
            return_graphql_wire_buf(wire);
            return Status::Reject;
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

/// Implements [`GraphqlAstBuilder`] for [`DirectGraphqlBuilder`] without intermediate template cloning.
impl GraphqlAstBuilder for DirectGraphqlBuilder<'_> {
    type ArgVal = Value;
    type ArrayAcc = Vec<Value>;
    type ObjectAcc = Map<String, Value>;
    type ArgsAcc = BTreeMap<String, Value>;
    type Field = FieldSelection;
    type Operation = ParsedOperation;

    /// Resolves a `$variable` name directly against the request variables map.
    ///
    /// # Arguments
    ///
    /// - `&str` - Variable identifier without leading `$`.
    ///
    /// # Returns
    ///
    /// - `Self::ArgVal` - Cloned variable value or `Value::Null`.
    #[inline(always)]
    fn resolve_var(&self, name: &str) -> Self::ArgVal {
        let Self { vars } = self;
        vars.get(name).cloned().unwrap_or(Value::Null)
    }

    /// Returns a static JSON literal value unchanged.
    ///
    /// # Arguments
    ///
    /// - `Value` - Parsed static JSON literal.
    ///
    /// # Returns
    ///
    /// - `Self::ArgVal` - Unchanged JSON value.
    #[inline(always)]
    fn make_static(&self, val: Value) -> Self::ArgVal {
        val
    }

    /// Creates an empty list accumulator.
    ///
    /// # Returns
    ///
    /// - `Self::ArrayAcc` - Empty `Vec<Value>`.
    #[inline(always)]
    fn new_array(&self) -> Self::ArrayAcc {
        Vec::new()
    }

    /// Appends one parsed element to the list accumulator.
    ///
    /// # Arguments
    ///
    /// - `&mut Self::ArrayAcc` - List accumulator.
    /// - `Self::ArgVal` - Parsed element value.
    #[inline(always)]
    fn push_array(&self, acc: &mut Self::ArrayAcc, elem: Self::ArgVal) {
        acc.push(elem);
    }

    /// Wraps accumulated elements into a `Value::Array`.
    ///
    /// # Arguments
    ///
    /// - `Self::ArrayAcc` - Accumulated elements.
    ///
    /// # Returns
    ///
    /// - `Self::ArgVal` - Finalized JSON array value.
    #[inline(always)]
    fn finish_array(&self, acc: Self::ArrayAcc) -> Self::ArgVal {
        Value::Array(acc)
    }

    /// Creates an empty JSON object accumulator.
    ///
    /// # Returns
    ///
    /// - `Self::ObjectAcc` - Empty JSON map.
    #[inline(always)]
    fn new_object(&self) -> Self::ObjectAcc {
        Map::new()
    }

    /// Inserts one parsed entry into the JSON object accumulator.
    ///
    /// # Arguments
    ///
    /// - `&mut Self::ObjectAcc` - Input object accumulator.
    /// - `String` - Field key.
    /// - `Self::ArgVal` - Parsed field value.
    #[inline(always)]
    fn insert_object(&self, acc: &mut Self::ObjectAcc, key: String, val: Self::ArgVal) {
        let _: Option<Value> = acc.insert(key, val);
    }

    /// Wraps accumulated entries into a `Value::Object`.
    ///
    /// # Arguments
    ///
    /// - `Self::ObjectAcc` - Accumulated object map.
    ///
    /// # Returns
    ///
    /// - `Self::ArgVal` - Finalized JSON object value.
    #[inline(always)]
    fn finish_object(&self, acc: Self::ObjectAcc) -> Self::ArgVal {
        Value::Object(acc)
    }

    /// Creates an empty field argument map.
    ///
    /// # Returns
    ///
    /// - `Self::ArgsAcc` - Empty `BTreeMap<String, Value>`.
    #[inline(always)]
    fn new_args(&self) -> Self::ArgsAcc {
        BTreeMap::new()
    }

    /// Inserts one parsed field argument into the map.
    ///
    /// # Arguments
    ///
    /// - `&mut Self::ArgsAcc` - Field argument map.
    /// - `String` - Argument name.
    /// - `Self::ArgVal` - Resolved argument value.
    #[inline(always)]
    fn insert_arg(&self, acc: &mut Self::ArgsAcc, key: String, val: Self::ArgVal) {
        let _: Option<Value> = acc.insert(key, val);
    }

    /// Skips duplicate-name tracking because [`FieldSelection`] does not project cached trees.
    ///
    /// # Arguments
    ///
    /// - `&[Self::Field]` - Previously parsed sibling fields.
    /// - `&str` - Current field name.
    /// - `&mut bool` - Unused duplicate-name flag.
    #[inline(always)]
    fn check_duplicate_name(&self, _fields: &[Self::Field], _name: &str, _has_dup: &mut bool) {}

    /// Constructs a public [`FieldSelection`] directly without cloning strings or refcounting arcs.
    ///
    /// # Arguments
    ///
    /// - `Option<String>` - Optional response alias.
    /// - `String` - Canonical field name.
    /// - `Self::ArgsAcc` - Resolved field arguments.
    /// - `Vec<Self::Field>` - Parsed nested sub-fields.
    /// - `bool` - Unused duplicate sub-field flag.
    ///
    /// # Returns
    ///
    /// - `Self::Field` - Finalized [`FieldSelection`].
    #[inline(always)]
    fn build_field(
        &self,
        alias: Option<String>,
        name: String,
        args: Self::ArgsAcc,
        sub_fields: Vec<Self::Field>,
        _has_duplicate_sub_names: bool,
    ) -> Self::Field {
        FieldSelection {
            alias,
            name,
            arguments: args,
            sub_fields,
        }
    }

    /// Constructs a public [`ParsedOperation`] directly.
    ///
    /// # Arguments
    ///
    /// - `OperationKind` - Parsed operation kind.
    /// - `Option<String>` - Optional operation name.
    /// - `Vec<Self::Field>` - Root field selections.
    ///
    /// # Returns
    ///
    /// - `Self::Operation` - Finalized [`ParsedOperation`].
    #[inline(always)]
    fn build_operation(
        &self,
        kind: OperationKind,
        name: Option<String>,
        selections: Vec<Self::Field>,
    ) -> Self::Operation {
        ParsedOperation {
            kind,
            name,
            selections,
        }
    }
}

/// Implements [`GraphqlAstBuilder`] for [`CachedGraphqlBuilder`] preserving `$variable` placeholders.
impl GraphqlAstBuilder for CachedGraphqlBuilder {
    type ArgVal = CachedArgValue;
    type ArrayAcc = CachedArrayAcc;
    type ObjectAcc = CachedObjectAcc;
    type ArgsAcc = CachedArgsAcc;
    type Field = CachedFieldSelection;
    type Operation = CachedOperation;

    /// Records a `$variable` placeholder for later per-request resolution.
    ///
    /// # Arguments
    ///
    /// - `&str` - Variable identifier without leading `$`.
    ///
    /// # Returns
    ///
    /// - `Self::ArgVal` - Variable placeholder node.
    #[inline(always)]
    fn resolve_var(&self, name: &str) -> Self::ArgVal {
        CachedArgValue::Var(name.to_owned())
    }

    /// Wraps a static JSON literal value in [`CachedArgValue::Static`].
    ///
    /// # Arguments
    ///
    /// - `Value` - Parsed static JSON literal.
    ///
    /// # Returns
    ///
    /// - `Self::ArgVal` - Static cached argument value.
    #[inline(always)]
    fn make_static(&self, val: Value) -> Self::ArgVal {
        CachedArgValue::Static(val)
    }

    /// Creates an empty cached list accumulator.
    ///
    /// # Returns
    ///
    /// - `Self::ArrayAcc` - Empty [`CachedArrayAcc`].
    #[inline(always)]
    fn new_array(&self) -> Self::ArrayAcc {
        CachedArrayAcc {
            static_items: Vec::new(),
            dynamic_items: None,
        }
    }

    /// Appends one element, promoting static items to dynamic templates on the first `$variable`.
    ///
    /// # Arguments
    ///
    /// - `&mut Self::ArrayAcc` - Cached list accumulator.
    /// - `Self::ArgVal` - Parsed element value.
    #[inline(always)]
    fn push_array(&self, acc: &mut Self::ArrayAcc, elem: Self::ArgVal) {
        if let Some(arr) = acc.dynamic_items.as_mut() {
            arr.push(elem);
        } else if let CachedArgValue::Static(v) = elem {
            acc.static_items.push(v);
        } else {
            let mut arr: Vec<CachedArgValue> = Vec::with_capacity(acc.static_items.len() + 1);
            for prev in acc.static_items.drain(..) {
                arr.push(CachedArgValue::Static(prev));
            }
            arr.push(elem);
            acc.dynamic_items = Some(arr);
        }
    }

    /// Finalizes a cached list accumulator into a static or dynamic [`CachedArgValue`].
    ///
    /// # Arguments
    ///
    /// - `Self::ArrayAcc` - Completed list accumulator.
    ///
    /// # Returns
    ///
    /// - `Self::ArgVal` - Static JSON array or dynamic template array.
    #[inline(always)]
    fn finish_array(&self, acc: Self::ArrayAcc) -> Self::ArgVal {
        if let Some(arr) = acc.dynamic_items {
            return CachedArgValue::Array(arr);
        }
        CachedArgValue::Static(Value::Array(acc.static_items))
    }

    /// Creates an empty cached input object accumulator.
    ///
    /// # Returns
    ///
    /// - `Self::ObjectAcc` - Empty [`CachedObjectAcc`].
    #[inline(always)]
    fn new_object(&self) -> Self::ObjectAcc {
        CachedObjectAcc {
            static_obj: Map::new(),
            dynamic_entries: None,
        }
    }

    /// Inserts one entry, promoting static entries to dynamic templates on the first `$variable`.
    ///
    /// # Arguments
    ///
    /// - `&mut Self::ObjectAcc` - Cached object accumulator.
    /// - `String` - Field key.
    /// - `Self::ArgVal` - Parsed field value.
    #[inline(always)]
    fn insert_object(&self, acc: &mut Self::ObjectAcc, key: String, val: Self::ArgVal) {
        if let Some(entries) = acc.dynamic_entries.as_mut() {
            entries.push((key, val));
        } else if let CachedArgValue::Static(v) = val {
            let _: Option<Value> = acc.static_obj.insert(key, v);
        } else {
            let mut entries: Vec<(String, CachedArgValue)> =
                Vec::with_capacity(acc.static_obj.len() + 1);
            for (prev_k, prev_v) in take(&mut acc.static_obj) {
                entries.push((prev_k, CachedArgValue::Static(prev_v)));
            }
            entries.push((key, val));
            acc.dynamic_entries = Some(entries);
        }
    }

    /// Finalizes a cached input object accumulator into a static or dynamic [`CachedArgValue`].
    ///
    /// # Arguments
    ///
    /// - `Self::ObjectAcc` - Completed object accumulator.
    ///
    /// # Returns
    ///
    /// - `Self::ArgVal` - Static JSON object or dynamic template object.
    #[inline(always)]
    fn finish_object(&self, acc: Self::ObjectAcc) -> Self::ArgVal {
        if let Some(entries) = acc.dynamic_entries {
            return CachedArgValue::Object(entries);
        }
        CachedArgValue::Static(Value::Object(acc.static_obj))
    }

    /// Creates an empty cached field argument accumulator.
    ///
    /// # Returns
    ///
    /// - `Self::ArgsAcc` - Empty [`CachedArgsAcc`].
    #[inline(always)]
    fn new_args(&self) -> Self::ArgsAcc {
        CachedArgsAcc {
            static_map: BTreeMap::new(),
            dynamic_opt: None,
        }
    }

    /// Inserts one field argument, promoting static arguments when a `$variable` appears.
    ///
    /// # Arguments
    ///
    /// - `&mut Self::ArgsAcc` - Cached field argument accumulator.
    /// - `String` - Argument name.
    /// - `Self::ArgVal` - Parsed argument value.
    #[inline(always)]
    fn insert_arg(&self, acc: &mut Self::ArgsAcc, key: String, val: Self::ArgVal) {
        if let Some(dyn_args) = acc.dynamic_opt.as_mut() {
            dyn_args.push((key, val));
        } else if let CachedArgValue::Static(v) = val {
            let _: Option<Value> = acc.static_map.insert(key, v);
        } else {
            let mut dyn_args: Vec<(String, CachedArgValue)> =
                Vec::with_capacity(acc.static_map.len() + 1);
            for (prev_k, prev_v) in take(&mut acc.static_map) {
                dyn_args.push((prev_k, CachedArgValue::Static(prev_v)));
            }
            dyn_args.push((key, val));
            acc.dynamic_opt = Some(dyn_args);
        }
    }

    /// Checks whether `name` duplicates any already-parsed sibling field name.
    ///
    /// # Arguments
    ///
    /// - `&[Self::Field]` - Previously parsed sibling cached fields.
    /// - `&str` - Current field name.
    /// - `&mut bool` - Running duplicate-name flag.
    #[inline(always)]
    fn check_duplicate_name(&self, fields: &[Self::Field], name: &str, has_dup: &mut bool) {
        if !*has_dup
            && fields
                .iter()
                .any(|existing: &CachedFieldSelection| existing.name == name)
        {
            *has_dup = true;
        }
    }

    /// Constructs a reusable [`CachedFieldSelection`] template node.
    ///
    /// # Arguments
    ///
    /// - `Option<String>` - Optional response alias.
    /// - `String` - Canonical field name.
    /// - `Self::ArgsAcc` - Accumulated static or dynamic arguments.
    /// - `Vec<Self::Field>` - Parsed nested sub-field templates.
    /// - `bool` - Whether nested sub-fields contain duplicate names.
    ///
    /// # Returns
    ///
    /// - `Self::Field` - Finalized [`CachedFieldSelection`].
    #[inline(always)]
    fn build_field(
        &self,
        alias: Option<String>,
        name: String,
        args: Self::ArgsAcc,
        sub_fields: Vec<Self::Field>,
        has_duplicate_sub_names: bool,
    ) -> Self::Field {
        let mut static_arguments: Arc<BTreeMap<String, Value>> = empty_graphql_args();
        let mut dynamic_arguments: Vec<(String, CachedArgValue)> = Vec::new();
        if let Some(dyn_args) = args.dynamic_opt {
            dynamic_arguments = dyn_args;
        } else if !args.static_map.is_empty() {
            static_arguments = Arc::new(args.static_map);
        }
        let response_key: String = match alias {
            Some(a) => a,
            None => name.clone(),
        };
        let mut key_prefix: Vec<u8> = Vec::with_capacity(response_key.len() + 3);
        key_prefix.push(b'"');
        key_prefix.extend_from_slice(response_key.as_bytes());
        key_prefix.extend_from_slice(GRAPHQL_KEY_COLON);
        let has_unique_sub_response_keys: bool = has_unique_response_keys(&sub_fields);
        CachedFieldSelection {
            name,
            response_key,
            key_json_prefix: key_prefix.into_boxed_slice(),
            static_arguments,
            dynamic_arguments,
            sub_fields,
            has_duplicate_sub_names,
            has_unique_sub_response_keys,
        }
    }

    /// Constructs a reusable [`CachedOperation`] template node.
    ///
    /// # Arguments
    ///
    /// - `OperationKind` - Parsed operation kind.
    /// - `Option<String>` - Unused operation name.
    /// - `Vec<Self::Field>` - Root cached field selection templates.
    ///
    /// # Returns
    ///
    /// - `Self::Operation` - Finalized [`CachedOperation`].
    #[inline(always)]
    fn build_operation(
        &self,
        kind: OperationKind,
        _name: Option<String>,
        selections: Vec<Self::Field>,
    ) -> Self::Operation {
        let has_unique_response_keys: bool = has_unique_response_keys(&selections);
        CachedOperation {
            kind,
            selections,
            has_unique_response_keys,
        }
    }
}
