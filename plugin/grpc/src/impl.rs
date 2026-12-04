use super::*;

/// Inherent implementation of [`GrpcStatus`].
impl GrpcStatus {
    /// Returns the canonical numeric gRPC status code (`0..=16`).
    ///
    /// # Returns
    ///
    /// - `u8` - Numeric status code.
    #[inline(always)]
    pub fn code(self) -> u8 {
        self as u8
    }

    /// Returns the pre-formatted static ASCII string for this gRPC status code.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Numeric code string (`"0"`..=`"16"`).
    #[inline(always)]
    pub(crate) fn code_str(self) -> &'static str {
        GRPC_STATUS_CODE_STRS[self as usize]
    }

    /// Converts a numeric code (`0..=16`) back into a [`GrpcStatus`].
    ///
    /// # Arguments
    ///
    /// - `u8` - Numeric gRPC status code.
    ///
    /// # Returns
    ///
    /// - `Self` - Matching status variant, or [`GrpcStatus::Unknown`] for unrecognised codes.
    #[inline]
    pub fn from_code(code: u8) -> Self {
        match code {
            0 => Self::Ok,
            1 => Self::Cancelled,
            2 => Self::Unknown,
            3 => Self::InvalidArgument,
            4 => Self::DeadlineExceeded,
            5 => Self::NotFound,
            6 => Self::AlreadyExists,
            7 => Self::PermissionDenied,
            8 => Self::ResourceExhausted,
            9 => Self::FailedPrecondition,
            10 => Self::Aborted,
            11 => Self::OutOfRange,
            12 => Self::Unimplemented,
            13 => Self::Internal,
            14 => Self::Unavailable,
            15 => Self::DataLoss,
            16 => Self::Unauthenticated,
            _ => Self::Unknown,
        }
    }
}

/// Formatting / debug-printing for [`GrpcError`].
impl Display for GrpcError {
    /// Formats the [`GrpcError`] via the supplied formatter.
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
            "gRPC status {}: {}",
            self.get_status().code(),
            self.get_message()
        )
    }
}

/// Implements [`Error`] for [`GrpcError`].
impl Error for GrpcError {}

/// Inherent implementation of [`GrpcError`].
impl GrpcError {
    /// Creates a new [`GrpcError`] with the supplied status code and message.
    ///
    /// # Arguments
    ///
    /// - `GrpcStatus` - Canonical gRPC status code.
    /// - `M` - Error message convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed gRPC error.
    pub fn new<M>(status: GrpcStatus, message: M) -> Self
    where
        M: Into<String>,
    {
        Self {
            status,
            message: message.into(),
        }
    }

    /// Returns the percent-encoded `grpc-message` header value.
    ///
    /// # Returns
    ///
    /// - `String` - Wire-safe percent-encoded message.
    #[inline]
    pub fn encoded_message(&self) -> String {
        percent_encode_grpc_message(self.get_message())
    }
}

/// Default construction for [`GrpcConfig`].
impl Default for GrpcConfig {
    /// Constructs a default [`GrpcConfig`] value.
    fn default() -> Self {
        Self {
            max_message_size: DEFAULT_GRPC_MAX_MESSAGE_SIZE,
            compression: Compress::Unknown,
        }
    }
}

/// Inherent implementation of [`GrpcConfig`].
impl GrpcConfig {
    /// Sets the maximum encoded and decoded message size in bytes.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum message length in bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_message_size(mut self, max_message_size: usize) -> Self {
        self.set_max_message_size(max_message_size);
        self
    }

    /// Sets the outgoing response frame compression algorithm.
    ///
    /// # Arguments
    ///
    /// - `Compress` - Compression coding (`Compress::Unknown` = identity).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_compression(mut self, compression: Compress) -> Self {
        self.set_compression(compression);
        self
    }
}

/// Inherent implementation of [`GrpcFrame`].
impl GrpcFrame {
    /// Creates an uncompressed [`GrpcFrame`] carrying `payload`.
    ///
    /// # Arguments
    ///
    /// - `Vec<u8>` - Raw message payload bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Uncompressed frame.
    #[inline]
    pub fn new(payload: Vec<u8>) -> Self {
        Self {
            compressed: false,
            payload,
        }
    }

    /// Encodes this frame directly into `out` in the 5-byte gRPC Length-Prefixed-Message wire format.
    ///
    /// # Arguments
    ///
    /// - `Compress` - Compression coding to apply (`Compress::Unknown` sends uncompressed).
    /// - `&mut Vec<u8>` - Destination wire buffer (appended to).
    ///
    /// # Returns
    ///
    /// - `Result<(), GrpcError>` - `Ok(())` on success, or [`GrpcStatus::ResourceExhausted`] on length overflow.
    #[inline]
    pub fn encode_into(&self, encoding: Compress, out: &mut Vec<u8>) -> Result<(), GrpcError> {
        let payload: &[u8] = self.get_payload().as_slice();
        if matches!(encoding, Compress::Unknown) {
            let len_u32: u32 = u32::try_from(payload.len()).map_err(|_| {
                GrpcError::new(GrpcStatus::ResourceExhausted, ERR_GRPC_MSG_TOO_LARGE)
            })?;
            let len_bytes: [u8; 4] = len_u32.to_be_bytes();
            let header: [u8; GRPC_FRAME_HEADER_LEN] =
                [0u8, len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]];
            out.reserve(GRPC_FRAME_HEADER_LEN + payload.len());
            out.extend_from_slice(&header);
            out.extend_from_slice(payload);
            return Ok(());
        }
        let compressed: Vec<u8> = encoding
            .encode(payload, GRPC_DECOMPRESS_BUF_SIZE)
            .into_owned();
        let len_u32: u32 = u32::try_from(compressed.len())
            .map_err(|_| GrpcError::new(GrpcStatus::ResourceExhausted, ERR_GRPC_MSG_TOO_LARGE))?;
        let len_bytes: [u8; 4] = len_u32.to_be_bytes();
        let header: [u8; GRPC_FRAME_HEADER_LEN] =
            [1u8, len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]];
        out.reserve(GRPC_FRAME_HEADER_LEN + compressed.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&compressed);
        Ok(())
    }

    /// Encodes this frame into the 5-byte gRPC Length-Prefixed-Message wire format.
    ///
    /// # Arguments
    ///
    /// - `Compress` - Compression coding to apply (`Compress::Unknown` sends uncompressed).
    ///
    /// # Returns
    ///
    /// - `Result<Vec<u8>, GrpcError>` - Wire bytes, or [`GrpcStatus::ResourceExhausted`] on length overflow.
    #[inline]
    pub fn encode(&self, encoding: Compress) -> Result<Vec<u8>, GrpcError> {
        if matches!(encoding, Compress::Unknown) {
            let payload: &[u8] = self.get_payload().as_slice();
            let len_u32: u32 = u32::try_from(payload.len()).map_err(|_| {
                GrpcError::new(GrpcStatus::ResourceExhausted, ERR_GRPC_MSG_TOO_LARGE)
            })?;
            let len_bytes: [u8; 4] = len_u32.to_be_bytes();
            let mut wire: Vec<u8> = Vec::with_capacity(GRPC_FRAME_HEADER_LEN + payload.len());
            wire.extend_from_slice(&[0u8, len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]);
            wire.extend_from_slice(payload);
            return Ok(wire);
        }
        let mut wire: Vec<u8> =
            Vec::with_capacity(GRPC_FRAME_HEADER_LEN + self.get_payload().len());
        self.encode_into(encoding, &mut wire)?;
        Ok(wire)
    }

    /// Decodes one 5-byte length-prefixed gRPC wire frame with optional spare capacity for in-place re-framing.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw HTTP/2 request body bytes.
    /// - `Compress` - Negotiated `grpc-encoding` coding (`Compress::Unknown` for identity).
    /// - `usize` - Maximum allowed encoded and decoded payload length.
    /// - `usize` - Extra spare capacity bytes reserved in the decoded uncompressed `Vec<u8>`.
    ///
    /// # Returns
    ///
    /// - `Result<(Self, usize), GrpcError>` - Decoded frame and consumed byte length.
    #[inline]
    fn decode_prefix_with_spare(
        raw: &[u8],
        encoding: Compress,
        max_message_size: usize,
        spare_cap: usize,
    ) -> Result<(Self, usize), GrpcError> {
        if raw.len() < GRPC_FRAME_HEADER_LEN {
            return Err(GrpcError::new(
                GrpcStatus::Internal,
                ERR_GRPC_TRUNCATED_HEADER,
            ));
        }
        let flag: u8 = raw[0];
        if flag > 1 {
            return Err(GrpcError::new(GrpcStatus::Internal, ERR_GRPC_INVALID_FLAG));
        }
        let declared_len: usize = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
        if declared_len > max_message_size {
            return Err(GrpcError::new(
                GrpcStatus::ResourceExhausted,
                ERR_GRPC_MSG_TOO_LARGE,
            ));
        }
        let body_end: usize = GRPC_FRAME_HEADER_LEN.saturating_add(declared_len);
        if raw.len() < body_end {
            return Err(GrpcError::new(
                GrpcStatus::Internal,
                ERR_GRPC_TRUNCATED_BODY,
            ));
        }
        let frame_slice: &[u8] = &raw[GRPC_FRAME_HEADER_LEN..body_end];
        if flag == 0 {
            let payload: Vec<u8> = if spare_cap == 0 {
                frame_slice.to_vec()
            } else {
                let mut buf: Vec<u8> = Vec::with_capacity(declared_len.saturating_add(spare_cap));
                buf.extend_from_slice(frame_slice);
                buf
            };
            return Ok((
                Self {
                    compressed: false,
                    payload,
                },
                body_end,
            ));
        }
        if matches!(encoding, Compress::Unknown) {
            return Err(GrpcError::new(
                GrpcStatus::Unimplemented,
                ERR_GRPC_UNSUPPORTED_ENCODING,
            ));
        }
        let decoded: Vec<u8> = encoding
            .decode(frame_slice, GRPC_DECOMPRESS_BUF_SIZE)
            .into_owned();
        if decoded.len() > max_message_size {
            return Err(GrpcError::new(
                GrpcStatus::ResourceExhausted,
                ERR_GRPC_MSG_TOO_LARGE,
            ));
        }
        Ok((
            Self {
                compressed: true,
                payload: decoded,
            },
            body_end,
        ))
    }

    /// Decodes one 5-byte length-prefixed gRPC wire frame enforcing `max_message_size` and decompression caps.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw HTTP/2 request body bytes.
    /// - `Compress` - Negotiated `grpc-encoding` coding (`Compress::Unknown` for identity).
    /// - `usize` - Maximum allowed encoded and decoded payload length.
    ///
    /// # Returns
    ///
    /// - `Result<Self, GrpcError>` - Decoded frame or canonical [`GrpcError`].
    #[inline]
    pub fn decode(
        raw: &[u8],
        encoding: Compress,
        max_message_size: usize,
    ) -> Result<Self, GrpcError> {
        let (frame, _): (Self, usize) =
            Self::decode_prefix_with_spare(raw, encoding, max_message_size, 0)?;
        Ok(frame)
    }

    /// Decodes a sequence of concatenated gRPC frames up to `max_frames` for streaming batches.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw HTTP/2 body containing zero or more length-prefixed frames.
    /// - `Compress` - Negotiated `grpc-encoding` coding.
    /// - `usize` - Maximum allowed per-frame size in bytes.
    /// - `usize` - Maximum number of frames permitted to prevent DoS fan-out.
    ///
    /// # Returns
    ///
    /// - `Result<Vec<Self>, GrpcError>` - Decoded frames in wire order.
    pub fn decode_many(
        raw: &[u8],
        encoding: Compress,
        max_message_size: usize,
        max_frames: usize,
    ) -> Result<Vec<Self>, GrpcError> {
        let mut frames: Vec<Self> = Vec::with_capacity(if raw.is_empty() { 0 } else { 1 });
        let mut offset: usize = 0;
        while offset < raw.len() {
            if frames.len() >= max_frames {
                return Err(GrpcError::new(
                    GrpcStatus::ResourceExhausted,
                    ERR_GRPC_MSG_TOO_LARGE,
                ));
            }
            let (frame, consumed): (Self, usize) =
                Self::decode_prefix_with_spare(&raw[offset..], encoding, max_message_size, 0)?;
            frames.push(frame);
            offset = offset.saturating_add(consumed);
        }
        Ok(frames)
    }
}

/// Default construction for [`GrpcRouter`].
impl Default for GrpcRouter {
    /// Constructs an empty [`GrpcRouter`].
    fn default() -> Self {
        Self {
            small_methods: Vec::new(),
            methods: hash_map_xx_hash3_64(),
            interceptors: Vec::new(),
        }
    }
}

/// Inherent implementation of [`GrpcRouter`].
impl GrpcRouter {
    /// Creates an empty [`GrpcRouter`].
    ///
    /// # Returns
    ///
    /// - `Self` - Empty service router.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an extensible [`GrpcInterceptor`] invoked before every service dispatch.
    ///
    /// # Arguments
    ///
    /// - `Arc<dyn GrpcInterceptor>` - Interceptor implementation.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - This router for fluent chaining.
    pub fn add_interceptor(&mut self, interceptor: Arc<dyn GrpcInterceptor>) -> &mut Self {
        let Self { interceptors, .. } = self;
        interceptors.push(interceptor);
        self
    }

    /// Registers a unary async gRPC method handler under full path `/package.Service/Method`.
    ///
    /// # Arguments
    ///
    /// - `P` - Full gRPC method path convertible into `String`.
    /// - `F` - Async handler receiving decoded request bytes and returning response bytes.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - This router for fluent chaining.
    pub fn register<P, F, Fut>(&mut self, path: P, handler: F) -> &mut Self
    where
        P: Into<String>,
        F: Fn(Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Vec<u8>, GrpcError>> + Send + 'static,
    {
        let Self {
            small_methods,
            methods,
            ..
        } = self;
        let path_str: String = path.into();
        let boxed: GrpcHandler = Arc::new(move |payload: Vec<u8>| Box::pin(handler(payload)));
        methods.insert(path_str.clone(), Arc::clone(&boxed));
        if methods.len() <= GRPC_SMALL_METHODS_LIMIT {
            if let Some((_, slot)) = small_methods
                .iter_mut()
                .find(|(existing, _): &&mut (String, GrpcHandler)| existing == &path_str)
            {
                *slot = boxed;
            } else {
                small_methods.push((path_str, boxed));
            }
        } else {
            small_methods.clear();
        }
        self
    }

    /// Looks up a registered handler by path, using linear scan for small routers to skip hashing.
    ///
    /// # Arguments
    ///
    /// - `&str` - Full gRPC method path.
    ///
    /// # Returns
    ///
    /// - `Option<&GrpcHandler>` - Borrowed handler if registered.
    #[inline(always)]
    fn find_handler(&self, path: &str) -> Option<&GrpcHandler> {
        let Self {
            small_methods,
            methods,
            ..
        } = self;
        if !small_methods.is_empty() {
            for (registered, handler) in small_methods {
                if registered.as_str() == path {
                    return Some(handler);
                }
            }
            return None;
        }
        methods.get(path)
    }

    /// Reports whether `path` is registered on this router.
    ///
    /// # Arguments
    ///
    /// - `&str` - Full gRPC path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when registered.
    #[inline]
    pub fn has_method(&self, path: &str) -> bool {
        self.find_handler(path).is_some()
    }

    /// Dispatches one gRPC unary call with interceptor check, frame decoding, optional timeout, and response framing.
    ///
    /// # Arguments
    ///
    /// - `&str` - Full gRPC method path.
    /// - `&[u8]` - Raw HTTP/2 request body bytes.
    /// - `Compress` - Incoming `grpc-encoding` coding.
    /// - `Option<Duration>` - Optional client `grpc-timeout` budget.
    /// - `&GrpcConfig` - Max message size and outgoing compression config.
    ///
    /// # Returns
    ///
    /// - `(GrpcStatus, String, Vec<u8>)` - `(status, percent_encoded_message, framed_response_body)`.
    pub async fn dispatch(
        &self,
        path: &str,
        raw_body: &[u8],
        req_encoding: Compress,
        deadline: Option<Duration>,
        config: &GrpcConfig,
    ) -> (GrpcStatus, String, Vec<u8>) {
        let Self { interceptors, .. } = self;
        for interceptor in interceptors {
            if let Err(err) = interceptor.before_call(path) {
                return (err.get_status(), err.encoded_message(), Vec::new());
            }
        }
        let Some(handler) = self.find_handler(path) else {
            return (
                GrpcStatus::Unimplemented,
                ERR_GRPC_UNIMPLEMENTED.to_owned(),
                Vec::new(),
            );
        };
        let spare_cap: usize = if matches!(config.get_compression(), Compress::Unknown) {
            GRPC_FRAME_HEADER_LEN
        } else {
            0
        };
        let frame: GrpcFrame = match GrpcFrame::decode_prefix_with_spare(
            raw_body,
            req_encoding,
            config.get_max_message_size(),
            spare_cap,
        ) {
            Ok((decoded, _)) => decoded,
            Err(err) => return (err.get_status(), err.encoded_message(), Vec::new()),
        };
        let outcome: Result<Vec<u8>, GrpcError> = match deadline {
            Some(limit) => match timeout(limit, handler(frame.payload)).await {
                Ok(res) => res,
                Err(_) => Err(GrpcError::new(
                    GrpcStatus::DeadlineExceeded,
                    ERR_GRPC_DEADLINE_EXCEEDED,
                )),
            },
            None => handler(frame.payload).await,
        };
        match outcome {
            Ok(resp_payload) => {
                if resp_payload.len() > config.get_max_message_size() {
                    return (
                        GrpcStatus::ResourceExhausted,
                        ERR_GRPC_MSG_TOO_LARGE.to_owned(),
                        Vec::new(),
                    );
                }
                let compression: Compress = config.get_compression();
                let encoded: Result<Vec<u8>, GrpcError> =
                    if matches!(compression, Compress::Unknown) {
                        encode_uncompressed_payload(resp_payload)
                    } else {
                        GrpcFrame::new(resp_payload).encode(compression)
                    };
                match encoded {
                    Ok(wire) => (GrpcStatus::Ok, String::new(), wire),
                    Err(err) => (err.get_status(), err.encoded_message(), Vec::new()),
                }
            }
            Err(err) => (err.get_status(), err.encoded_message(), Vec::new()),
        }
    }
}

/// Inherent implementation of [`GrpcPlugin`].
impl GrpcPlugin {
    /// Initializes the global [`GrpcPlugin`] once with `config` and `router`.
    ///
    /// # Arguments
    ///
    /// - `GrpcConfig` - gRPC plugin configuration.
    /// - `GrpcRouter` - Registered service router.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(config: GrpcConfig, router: GrpcRouter) -> &'static Self {
        GRPC_PLUGIN.get_or_init(|| Self { config, router })
    }

    /// Returns the initialized global [`GrpcPlugin`], if [`GrpcPlugin::init`] was called.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        GRPC_PLUGIN.get()
    }

    /// Returns the active [`GrpcConfig`].
    ///
    /// # Returns
    ///
    /// - `&GrpcConfig` - Active configuration.
    #[inline(always)]
    pub fn get_config(&self) -> &GrpcConfig {
        &self.config
    }

    /// Returns the active [`GrpcRouter`].
    ///
    /// # Returns
    ///
    /// - `&GrpcRouter` - Registered service router.
    #[inline(always)]
    pub fn get_router(&self) -> &GrpcRouter {
        &self.router
    }
}

/// Implements [`ServerHook`] for [`GrpcHook`].
impl ServerHook for GrpcHook {
    /// Constructs a per-request [`GrpcHook`].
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

    /// Dispatches incoming gRPC requests carrying `Content-Type: application/grpc*`.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when unconfigured or non-gRPC; `Status::Reject` once answered.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = GrpcPlugin::get() else {
            return Status::Continue;
        };
        let req: &Request = ctx.get_request();
        let is_grpc: bool =
            request_header_back(req, CONTENT_TYPE).is_some_and(is_grpc_content_type);
        if !is_grpc {
            return Status::Continue;
        }
        if !req.get_method().is_post() {
            ctx.get_mut_response()
                .set_status_code(HttpStatus::MethodNotAllowed.code())
                .set_body(&[] as &[u8]);
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
            return Status::Reject;
        }
        let req_encoding: Compress =
            parse_grpc_encoding(request_header_back(req, GRPC_ENCODING_HEADER));
        let deadline: Option<Duration> =
            request_header_back(req, GRPC_TIMEOUT_HEADER).and_then(parse_grpc_timeout);
        let config: &GrpcConfig = plugin.get_config();
        let (status, encoded_msg, wire_body): (GrpcStatus, String, Vec<u8>) = plugin
            .get_router()
            .dispatch(
                req.get_path(),
                req.get_body(),
                req_encoding,
                deadline,
                config,
            )
            .await;
        let is_h2: bool = ctx.get_request().get_version().is_http2();
        let can_fast_wire: bool = (is_h2 || ctx.get_request().get_version().is_http1_1())
            && ctx.get_response().get_headers().is_empty()
            && encoded_msg.is_empty()
            && matches!(config.get_compression(), Compress::Unknown);
        if can_fast_wire {
            let wire_prefix: &[u8] = if is_h2 {
                GRPC_WIRE_H2_PREFIX
            } else {
                GRPC_WIRE_PREFIX
            };
            let status_bytes: &[u8] = status.code_str().as_bytes();
            let mut len_buf: [u8; GRPC_LEN_STACK_BUF] = [0u8; GRPC_LEN_STACK_BUF];
            let len_bytes: &[u8] = format_usize_stack(wire_body.len(), &mut len_buf);
            let total_len: usize = wire_prefix.len()
                + status_bytes.len()
                + GRPC_WIRE_CL.len()
                + len_bytes.len()
                + GRPC_WIRE_END.len()
                + wire_body.len();
            if total_len <= GRPC_WIRE_FAST_STACK_CAP {
                let mut stack: [u8; GRPC_WIRE_FAST_STACK_CAP] = [0u8; GRPC_WIRE_FAST_STACK_CAP];
                let mut off: usize = 0;
                stack[off..off + wire_prefix.len()].copy_from_slice(wire_prefix);
                off += wire_prefix.len();
                stack[off..off + status_bytes.len()].copy_from_slice(status_bytes);
                off += status_bytes.len();
                stack[off..off + GRPC_WIRE_CL.len()].copy_from_slice(GRPC_WIRE_CL);
                off += GRPC_WIRE_CL.len();
                stack[off..off + len_bytes.len()].copy_from_slice(len_bytes);
                off += len_bytes.len();
                stack[off..off + GRPC_WIRE_END.len()].copy_from_slice(GRPC_WIRE_END);
                off += GRPC_WIRE_END.len();
                stack[off..off + wire_body.len()].copy_from_slice(&wire_body);
                let _: Result<(), ResponseError> = stream.try_send(&stack[..total_len]).await;
                return Status::Reject;
            }
            if total_len <= GRPC_WIRE_STACK_CAP {
                let mut stack: [u8; GRPC_WIRE_STACK_CAP] = [0u8; GRPC_WIRE_STACK_CAP];
                let mut off: usize = 0;
                stack[off..off + wire_prefix.len()].copy_from_slice(wire_prefix);
                off += wire_prefix.len();
                stack[off..off + status_bytes.len()].copy_from_slice(status_bytes);
                off += status_bytes.len();
                stack[off..off + GRPC_WIRE_CL.len()].copy_from_slice(GRPC_WIRE_CL);
                off += GRPC_WIRE_CL.len();
                stack[off..off + len_bytes.len()].copy_from_slice(len_bytes);
                off += len_bytes.len();
                stack[off..off + GRPC_WIRE_END.len()].copy_from_slice(GRPC_WIRE_END);
                off += GRPC_WIRE_END.len();
                stack[off..off + wire_body.len()].copy_from_slice(&wire_body);
                let _: Result<(), ResponseError> = stream.try_send(&stack[..total_len]).await;
                return Status::Reject;
            }
        }
        let response: &mut Response = ctx.get_mut_response();
        response
            .set_status_code(HttpStatus::Ok.code())
            .set_header(CONTENT_TYPE, GRPC_CONTENT_TYPE)
            .set_header(GRPC_STATUS_HEADER, status.code_str())
            .set_body(wire_body);
        if !encoded_msg.is_empty() {
            response.set_header(GRPC_MESSAGE_HEADER, encoded_msg);
        }
        if !matches!(config.get_compression(), Compress::Unknown) && status == GrpcStatus::Ok {
            response.set_header(GRPC_ENCODING_HEADER, config.get_compression().as_str());
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        Status::Reject
    }

    /// Synchronous fast path avoiding future construction when unconfigured or request is not gRPC.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` for non-gRPC traffic, or `None` to dispatch gRPC.
    #[inline(always)]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if GrpcPlugin::get().is_none() {
            return Some(Status::Continue);
        }
        let req: &Request = ctx.get_request();
        if !request_header_back(req, CONTENT_TYPE).is_some_and(is_grpc_content_type) {
            return Some(Status::Continue);
        }
        None
    }
}
