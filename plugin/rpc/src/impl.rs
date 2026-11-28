use super::*;

/// Formatting / debug-printing for [`RpcError`].
impl Display for RpcError {
    /// Formats the [`RpcError`] via the supplied formatter.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - The formatter receiving the formatted output.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - A `fmt::Result` value.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "JSON-RPC error {}: {}",
            self.get_code(),
            self.get_message()
        )
    }
}

/// Implements [`Error`] for [`RpcError`].
impl Error for RpcError {}

/// Inherent implementation of [`RpcError`].
impl RpcError {
    /// Builds a JSON-RPC 2.0 Parse Error (`-32700`).
    ///
    /// # Returns
    ///
    /// - `Self` - Parse error object.
    pub fn parse_error() -> Self {
        Self::custom(RPC_PARSE_ERROR, MSG_PARSE_ERROR, None)
    }

    /// Builds a JSON-RPC 2.0 Invalid Request error (`-32600`).
    ///
    /// # Returns
    ///
    /// - `Self` - Invalid request error object.
    pub fn invalid_request() -> Self {
        Self::custom(RPC_INVALID_REQUEST, MSG_INVALID_REQUEST, None)
    }

    /// Builds a JSON-RPC 2.0 Method Not Found error (`-32601`).
    ///
    /// # Returns
    ///
    /// - `Self` - Method not found error object.
    pub fn method_not_found() -> Self {
        Self::custom(RPC_METHOD_NOT_FOUND, MSG_METHOD_NOT_FOUND, None)
    }

    /// Builds a JSON-RPC 2.0 Invalid Params error (`-32602`).
    ///
    /// # Arguments
    ///
    /// - `Option<Value>` - Optional detail describing the parameter validation failure.
    ///
    /// # Returns
    ///
    /// - `Self` - Invalid params error object.
    pub fn invalid_params(data: Option<Value>) -> Self {
        Self::custom(RPC_INVALID_PARAMS, MSG_INVALID_PARAMS, data)
    }

    /// Builds a JSON-RPC 2.0 Internal Error (`-32603`).
    ///
    /// # Arguments
    ///
    /// - `Option<Value>` - Optional detail payload.
    ///
    /// # Returns
    ///
    /// - `Self` - Internal error object.
    pub fn internal_error(data: Option<Value>) -> Self {
        Self::custom(RPC_INTERNAL_ERROR, MSG_INTERNAL_ERROR, data)
    }

    /// Builds a custom JSON-RPC error with explicit code, message, and optional data.
    ///
    /// # Arguments
    ///
    /// - `i64` - Numeric error code.
    /// - `M` - Error message convertible into `String`.
    /// - `Option<Value>` - Optional structured error payload.
    ///
    /// # Returns
    ///
    /// - `Self` - Custom error object.
    pub fn custom<M>(code: i64, message: M, data: Option<Value>) -> Self
    where
        M: Into<String>,
    {
        Self {
            code,
            message: message.into(),
            data,
        }
    }
}

/// Inherent implementation of [`RpcResponse`].
impl RpcResponse {
    /// Creates a success [`RpcResponse`] carrying `result`.
    ///
    /// # Arguments
    ///
    /// - `RpcId` - Request correlation identifier.
    /// - `Value` - Method return value.
    ///
    /// # Returns
    ///
    /// - `Self` - JSON-RPC 2.0 success response.
    pub fn success(id: RpcId, result: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            result: Some(result),
            error: None,
            id,
        }
    }

    /// Creates an error [`RpcResponse`] carrying `error`.
    ///
    /// # Arguments
    ///
    /// - `RpcId` - Request correlation identifier (`RpcId::Null` when unparseable).
    /// - `RpcError` - Structured error object.
    ///
    /// # Returns
    ///
    /// - `Self` - JSON-RPC 2.0 error response.
    pub fn failure(id: RpcId, error: RpcError) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            result: None,
            error: Some(error),
            id,
        }
    }
}

/// Default construction for [`RpcConfig`].
impl Default for RpcConfig {
    /// Constructs a default [`RpcConfig`] value.
    fn default() -> Self {
        Self {
            endpoint: DEFAULT_RPC_ENDPOINT.to_owned(),
            max_body_size: DEFAULT_RPC_MAX_BODY_SIZE,
            max_batch_size: DEFAULT_RPC_MAX_BATCH_SIZE,
        }
    }
}

/// Inherent implementation of [`RpcConfig`].
impl RpcConfig {
    /// Sets the HTTP endpoint path matched by [`RpcHook`].
    ///
    /// # Arguments
    ///
    /// - `E` - Endpoint path convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_endpoint<E>(mut self, endpoint: E) -> Self
    where
        E: Into<String>,
    {
        self.set_endpoint(endpoint.into());
        self
    }

    /// Sets the maximum accepted JSON-RPC request body size in bytes.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum body size in bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_body_size(mut self, max_body_size: usize) -> Self {
        self.set_max_body_size(max_body_size);
        self
    }

    /// Sets the maximum batch array length permitted per request.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum items per batch.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_batch_size(mut self, max_batch_size: usize) -> Self {
        self.set_max_batch_size(max_batch_size);
        self
    }
}

/// Default construction for [`RpcRouter`].
impl Default for RpcRouter {
    /// Constructs an empty [`RpcRouter`].
    fn default() -> Self {
        Self {
            methods: hash_map_xx_hash3_64(),
            interceptors: Vec::new(),
        }
    }
}

/// Inherent constructors for [`CompactRpcResponse`].
impl CompactRpcResponse {
    /// Builds a compact success envelope borrowing the static JSON-RPC version string.
    ///
    /// # Arguments
    ///
    /// - `RpcId` - Correlation identifier.
    /// - `Value` - Result payload.
    ///
    /// # Returns
    ///
    /// - `Self` - Success response envelope.
    #[inline]
    pub(crate) fn success(id: RpcId, result: Value) -> Self {
        Self {
            result: Some(result),
            error: None,
            id,
        }
    }

    /// Builds a compact error envelope serialized directly with static framing.
    ///
    /// # Arguments
    ///
    /// - `RpcId` - Correlation identifier.
    /// - `RpcError` - Structured error object.
    ///
    /// # Returns
    ///
    /// - `Self` - Error response envelope.
    #[inline]
    pub(crate) fn failure(id: RpcId, error: RpcError) -> Self {
        Self {
            result: None,
            error: Some(error),
            id,
        }
    }
}

/// Inherent implementation of [`RpcRouter`].
impl RpcRouter {
    /// Creates an empty [`RpcRouter`].
    ///
    /// # Returns
    ///
    /// - `Self` - Empty router.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an extensible [`RpcInterceptor`] invoked before every method dispatch.
    ///
    /// # Arguments
    ///
    /// - `SharedRpcInterceptor` - Interceptor implementation.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - This router for fluent chaining.
    pub fn add_interceptor(&mut self, interceptor: SharedRpcInterceptor) -> &mut Self {
        let Self { interceptors, .. } = self;
        interceptors.push(interceptor);
        self
    }

    /// Registers an async method handler under `name`.
    ///
    /// # Arguments
    ///
    /// - `N` - Method name convertible into `String`.
    /// - `F` - Async callback accepting `Option<Value>` and returning `Fut`.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - This router for fluent chaining.
    pub fn register<N, F, Fut>(&mut self, name: N, handler: F) -> &mut Self
    where
        N: Into<String>,
        F: Fn(Option<Value>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, RpcError>> + Send + 'static,
    {
        let Self { methods, .. } = self;
        let boxed: RpcHandler = Arc::new(move |params: Option<Value>| Box::pin(handler(params)));
        methods.insert(name.into(), boxed);
        self
    }

    /// Reports whether `name` is registered on this router.
    ///
    /// # Arguments
    ///
    /// - `&str` - Method name to check.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when registered.
    pub fn has_method(&self, name: &str) -> bool {
        let Self { methods, .. } = self;
        methods.contains_key(name)
    }

    /// Returns a list of all registered method names.
    ///
    /// # Returns
    ///
    /// - `Vec<String>` - Registered method names.
    pub fn method_names(&self) -> Vec<String> {
        let Self { methods, .. } = self;
        methods.keys().cloned().collect()
    }

    /// Resolves one incoming JSON value into either an immediate response or a ready async call.
    ///
    /// # Arguments
    ///
    /// - `Value` - Raw JSON object value.
    ///
    /// # Returns
    ///
    /// - `PreparedRpcCall` - Executable handler tuple or immediate reply/notification skip.
    fn prepare_call(&self, raw: Value) -> PreparedRpcCall {
        let Self {
            methods,
            interceptors,
        } = self;
        let req: RpcRequest = match from_value(raw) {
            Ok(parsed) => parsed,
            Err(_) => {
                return Err(Some(Box::new(RpcResponse::failure(
                    RpcId::Null,
                    RpcError::invalid_request(),
                ))));
            }
        };
        let RpcRequest {
            jsonrpc,
            method,
            params,
            id,
        }: RpcRequest = req;
        if jsonrpc != JSONRPC_VERSION || method.is_empty() {
            return Err(Some(Box::new(RpcResponse::failure(
                id.unwrap_or(RpcId::Null),
                RpcError::invalid_request(),
            ))));
        }
        for interceptor in interceptors {
            if let Err(err) = interceptor.before_call(&method, &params) {
                return Err(id.map(|corr: RpcId| Box::new(RpcResponse::failure(corr, err))));
            }
        }
        let Some(handler) = methods.get(method.as_str()) else {
            return Err(id.map(|corr: RpcId| {
                Box::new(RpcResponse::failure(corr, RpcError::method_not_found()))
            }));
        };
        Ok((Arc::clone(handler), params, id))
    }

    /// Resolves one zero-copy [`BorrowedRpcRequest`] into an immediate compact reply or an async handler call.
    ///
    /// # Arguments
    ///
    /// - `BorrowedRpcRequest<'_>` - Deserialized request envelope borrowing method/version slices.
    ///
    /// # Returns
    ///
    /// - `PreparedBorrowedCall` - Ready call or short-circuit reply.
    #[inline]
    fn prepare_borrowed_call(&self, req: BorrowedRpcRequest<'_>) -> PreparedBorrowedCall {
        let Self {
            methods,
            interceptors,
        } = self;
        let BorrowedRpcRequest {
            jsonrpc,
            method,
            params,
            id,
        }: BorrowedRpcRequest<'_> = req;
        let Some(BorrowedStr(method_name)) = method else {
            return Err(Some(Box::new(CompactRpcResponse::failure(
                id.unwrap_or(RpcId::Null),
                RpcError::invalid_request(),
            ))));
        };
        let version_ok: bool = matches!(
            jsonrpc,
            Some(BorrowedStr(ref ver)) if ver.as_ref() == JSONRPC_VERSION
        );
        if !version_ok || method_name.is_empty() {
            return Err(Some(Box::new(CompactRpcResponse::failure(
                id.unwrap_or(RpcId::Null),
                RpcError::invalid_request(),
            ))));
        }
        let method_str: &str = method_name.as_ref();
        for interceptor in interceptors {
            if let Err(err) = interceptor.before_call(method_str, &params) {
                return Err(id.map(|corr: RpcId| Box::new(CompactRpcResponse::failure(corr, err))));
            }
        }
        let Some(handler) = methods.get(method_str) else {
            return Err(id.map(|corr: RpcId| {
                Box::new(CompactRpcResponse::failure(
                    corr,
                    RpcError::method_not_found(),
                ))
            }));
        };
        Ok((Arc::clone(handler), params, id))
    }

    /// Dispatches one parsed JSON value representing a single JSON-RPC 2.0 call or notification.
    ///
    /// # Arguments
    ///
    /// - `Value` - Raw JSON object value.
    ///
    /// # Returns
    ///
    /// - `Option<RpcResponse>` - `None` for valid notifications, otherwise the response envelope.
    pub async fn dispatch_value(&self, raw: Value) -> Option<RpcResponse> {
        match self.prepare_call(raw) {
            Ok((handler, params, id_opt)) => {
                let outcome: Result<Value, RpcError> = handler(params).await;
                let id: RpcId = id_opt?;
                match outcome {
                    Ok(value) => Some(RpcResponse::success(id, value)),
                    Err(err) => Some(RpcResponse::failure(id, err)),
                }
            }
            Err(immediate) => immediate.map(|resp: Box<RpcResponse>| *resp),
        }
    }

    /// Parses and dispatches raw JSON-RPC 2.0 request bytes (single call, notification, or concurrent batch).
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw HTTP request payload bytes.
    /// - `&RpcConfig` - Batch and payload safety bounds.
    ///
    /// # Returns
    ///
    /// - `Option<Vec<u8>>` - Serialized JSON response bytes, or `None` when every call was a notification.
    pub async fn dispatch_bytes(&self, raw: &[u8], config: &RpcConfig) -> Option<Vec<u8>> {
        let Some(first_byte) = first_non_ws_byte(raw) else {
            return Some(PREBUILT_PARSE_ERROR.to_vec());
        };
        if first_byte == b'{' {
            let req: BorrowedRpcRequest<'_> = match from_slice(raw) {
                Ok(parsed) => parsed,
                Err(err) => {
                    if err.is_syntax() || err.is_eof() {
                        return Some(PREBUILT_PARSE_ERROR.to_vec());
                    }
                    if from_slice::<IgnoredAny>(raw).is_ok() {
                        return Some(PREBUILT_INVALID_REQUEST.to_vec());
                    }
                    return Some(PREBUILT_PARSE_ERROR.to_vec());
                }
            };
            return match self.prepare_borrowed_call(req) {
                Ok((handler, params, id_opt)) => {
                    let outcome: Result<Value, RpcError> = handler(params).await;
                    let id: RpcId = id_opt?;
                    let compact: CompactRpcResponse = match outcome {
                        Ok(value) => CompactRpcResponse::success(id, value),
                        Err(err) => CompactRpcResponse::failure(id, err),
                    };
                    Some(encode_compact_response(&compact))
                }
                Err(immediate) => {
                    immediate.map(|resp: Box<CompactRpcResponse>| encode_compact_response(&resp))
                }
            };
        }
        if first_byte == b'[' {
            let items: Vec<BorrowedBatchItem<'_>> = match from_slice(raw) {
                Ok(parsed) => parsed,
                Err(_) => return Some(PREBUILT_PARSE_ERROR.to_vec()),
            };
            if items.is_empty() {
                return Some(PREBUILT_INVALID_REQUEST.to_vec());
            }
            if items.len() > config.get_max_batch_size() {
                return Some(PREBUILT_BATCH_TOO_LARGE.to_vec());
            }
            let mut slots: Vec<Option<BatchDispatchSlot>> = Vec::with_capacity(items.len());
            let mut pending_count: usize = 0;
            for item in items {
                match item {
                    BorrowedBatchItem::Request(req) => match self.prepare_borrowed_call(req) {
                        Ok((handler, params, id)) => {
                            pending_count += 1;
                            slots.push(Some(BatchDispatchSlot::Pending {
                                future: handler(params),
                                id,
                            }));
                        }
                        Err(immediate) => {
                            slots.push(immediate.map(|resp: Box<CompactRpcResponse>| {
                                BatchDispatchSlot::Ready(*resp)
                            }));
                        }
                    },
                    BorrowedBatchItem::Invalid(_) => {
                        slots.push(Some(BatchDispatchSlot::Ready(CompactRpcResponse::failure(
                            RpcId::Null,
                            RpcError::invalid_request(),
                        ))));
                    }
                }
            }
            if pending_count > 0 {
                let mut remaining: usize = pending_count;
                poll_fn(|cx: &mut task::Context<'_>| {
                    for slot_opt in slots.iter_mut() {
                        if let Some(BatchDispatchSlot::Pending { future, .. }) = slot_opt
                            && let Poll::Ready(outcome) = future.as_mut().poll(cx)
                        {
                            let ready_slot: Option<BatchDispatchSlot> = match slot_opt.take() {
                                Some(BatchDispatchSlot::Pending { id: Some(corr), .. }) => {
                                    let compact: CompactRpcResponse = match outcome {
                                        Ok(value) => CompactRpcResponse::success(corr, value),
                                        Err(err) => CompactRpcResponse::failure(corr, err),
                                    };
                                    Some(BatchDispatchSlot::Ready(compact))
                                }
                                _ => None,
                            };
                            *slot_opt = ready_slot;
                            remaining -= 1;
                        }
                    }
                    if remaining == 0 {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
            }
            return encode_ready_batch_slots(&slots);
        }
        if from_slice::<IgnoredAny>(raw).is_ok() {
            Some(PREBUILT_INVALID_REQUEST.to_vec())
        } else {
            Some(PREBUILT_PARSE_ERROR.to_vec())
        }
    }
}

/// Inherent implementation of [`RpcPlugin`].
impl RpcPlugin {
    /// Initializes the global [`RpcPlugin`] once with `config` and `router`.
    ///
    /// # Arguments
    ///
    /// - `RpcConfig` - JSON-RPC server configuration.
    /// - `RpcRouter` - Registered method router.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(config: RpcConfig, router: RpcRouter) -> &'static Self {
        RPC_PLUGIN.get_or_init(|| Self { config, router })
    }

    /// Returns the initialized global [`RpcPlugin`], if [`RpcPlugin::init`] was called.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    pub fn get() -> Option<&'static Self> {
        RPC_PLUGIN.get()
    }

    /// Returns the active [`RpcConfig`].
    ///
    /// # Returns
    ///
    /// - `&RpcConfig` - Active configuration.
    pub fn get_config(&self) -> &RpcConfig {
        &self.config
    }

    /// Returns the active [`RpcRouter`].
    ///
    /// # Returns
    ///
    /// - `&RpcRouter` - Registered method router.
    pub fn get_router(&self) -> &RpcRouter {
        &self.router
    }
}

/// Implements [`ServerHook`] for [`RpcHook`].
impl ServerHook for RpcHook {
    /// Constructs a per-request [`RpcHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Handles JSON-RPC 2.0 `POST` requests matching the configured endpoint.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when unconfigured or path does not match; `Status::Reject` once answered.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = RpcPlugin::get() else {
            return Status::Continue;
        };
        let config: &RpcConfig = plugin.get_config();
        if ctx.get_request().get_path() != config.get_endpoint() {
            return Status::Continue;
        }
        if !ctx.get_request().get_method().is_post() {
            ctx.get_mut_response()
                .set_status_code(HttpStatus::MethodNotAllowed.code())
                .set_body(Vec::new());
            let wire: ResponseData = ctx.get_mut_response().build();
            let _: Result<(), ResponseError> = stream.try_send(&wire).await;
            return Status::Reject;
        }
        let body: &[u8] = ctx.get_request().get_body();
        if body.len() > config.get_max_body_size() {
            ctx.get_mut_response()
                .set_status_code(HttpStatus::PayloadTooLarge.code())
                .set_body(Vec::new());
            let wire: ResponseData = ctx.get_mut_response().build();
            let _: Result<(), ResponseError> = stream.try_send(&wire).await;
            return Status::Reject;
        }
        match plugin.get_router().dispatch_bytes(body, config).await {
            Some(payload) => {
                ctx.get_mut_response()
                    .set_status_code(HttpStatus::Ok.code())
                    .set_header(CONTENT_TYPE, APPLICATION_JSON);
                *ctx.get_mut_response().get_mut_body() = payload;
            }
            None => {
                ctx.get_mut_response()
                    .set_status_code(HttpStatus::NoContent.code())
                    .get_mut_body()
                    .clear();
            }
        }
        let wire: ResponseData = ctx.get_mut_response().build();
        let _: Result<(), ResponseError> = stream.try_send(&wire).await;
        Status::Reject
    }
}
