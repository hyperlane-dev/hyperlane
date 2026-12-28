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
        GrpcPlugin::percent_encode_grpc_message(self.get_message())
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

    /// Outlined cold path encoding a compressed gRPC frame into `out`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Uncompressed message payload bytes.
    /// - `Compress` - Non-identity compression algorithm.
    /// - `&mut Vec<u8>` - Destination wire buffer.
    ///
    /// # Returns
    ///
    /// - `Result<(), GrpcError>` - `Ok(())` on success, or [`GrpcStatus::ResourceExhausted`] on length overflow.
    #[cold]
    #[inline(never)]
    fn encode_compressed_into_cold(
        payload: &[u8],
        encoding: Compress,
        out: &mut Vec<u8>,
    ) -> Result<(), GrpcError> {
        let header_pos: usize = out.len();
        out.reserve(GRPC_FRAME_HEADER_LEN + payload.len().min(GRPC_DECOMPRESS_BUF_SIZE));
        out.extend_from_slice(&[1u8, 0u8, 0u8, 0u8, 0u8]);
        let _: bool = encoding.encode_into(payload, out);
        let compressed_len: usize = out.len().saturating_sub(header_pos + GRPC_FRAME_HEADER_LEN);
        finalize_compressed_frame(out, header_pos, compressed_len)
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
            let len_u32: u32 = checked_frame_len(payload.len())?;
            let len_bytes: [u8; 4] = len_u32.to_be_bytes();
            let old_len: usize = out.len();
            let total_add: usize = GRPC_FRAME_HEADER_LEN + payload.len();
            if out.capacity() - old_len < total_add {
                out.reserve(total_add);
            }
            unsafe {
                let dst: *mut u8 = out.as_mut_ptr().add(old_len);
                dst.write(0u8);
                dst.add(1).copy_from_nonoverlapping(len_bytes.as_ptr(), 4);
                dst.add(GRPC_FRAME_HEADER_LEN)
                    .copy_from_nonoverlapping(payload.as_ptr(), payload.len());
                out.set_len(old_len + total_add);
            }
            return Ok(());
        }
        Self::encode_compressed_into_cold(payload, encoding, out)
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
        Self::decode_compressed_frame_cold(frame_slice, encoding, max_message_size, body_end)
    }

    /// Outlined cold path decompressing a flagged gRPC frame enforcing gzip trailer and size caps.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Compressed payload bytes.
    /// - `Compress` - Negotiated `grpc-encoding` coding.
    /// - `usize` - Maximum allowed decompressed payload size.
    /// - `usize` - Consumed wire byte length for this frame.
    ///
    /// # Returns
    ///
    /// - `Result<(Self, usize), GrpcError>` - Decoded compressed frame and consumed length.
    #[cold]
    #[inline(never)]
    fn decode_compressed_frame_cold(
        frame_slice: &[u8],
        encoding: Compress,
        max_message_size: usize,
        body_end: usize,
    ) -> Result<(Self, usize), GrpcError> {
        if matches!(encoding, Compress::Unknown) {
            return Err(GrpcError::new(
                GrpcStatus::Unimplemented,
                ERR_GRPC_UNSUPPORTED_ENCODING,
            ));
        }
        if matches!(encoding, Compress::Gzip)
            && frame_slice.len() >= GZIP_MIN_LEN
            && frame_slice[0] == GZIP_MAGIC_0
            && frame_slice[1] == GZIP_MAGIC_1
        {
            let tail: usize = frame_slice.len();
            let trailer_isize: usize = u32::from_le_bytes([
                frame_slice[tail - 4],
                frame_slice[tail - 3],
                frame_slice[tail - 2],
                frame_slice[tail - 1],
            ]) as usize;
            if trailer_isize > max_message_size {
                return Err(GrpcError::new(
                    GrpcStatus::ResourceExhausted,
                    ERR_GRPC_MSG_TOO_LARGE,
                ));
            }
        }
        let decode_hint: usize = max_message_size.min(GRPC_DECOMPRESS_BUF_SIZE);
        let decoded: Vec<u8> = encoding.decode(frame_slice, decode_hint).into_owned();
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

/// Marks [`InlineGrpcFuture`] as `Send` because constructors require `Fut: Send + 'static`.
unsafe impl Send for InlineGrpcFuture {}

/// Inherent construction for [`InlineGrpcFuture`].
impl InlineGrpcFuture {
    /// Stores `fut` inline in 128-byte aligned storage when it fits, falling back to `Box::pin` otherwise.
    ///
    /// # Arguments
    ///
    /// - `Fut` - Concrete async handler future.
    ///
    /// # Returns
    ///
    /// - `Self` - Inline-or-boxed future wrapper.
    #[inline(always)]
    pub(crate) fn new<Fut>(fut: Fut) -> Self
    where
        Fut: Future<Output = Result<Vec<u8>, GrpcError>> + Send + 'static,
    {
        if size_of::<Fut>() <= GRPC_INLINE_FUT_WORDS * size_of::<u64>()
            && align_of::<Fut>() <= align_of::<u64>()
        {
            let mut buf: [MaybeUninit<u64>; GRPC_INLINE_FUT_WORDS] =
                [const { MaybeUninit::uninit() }; GRPC_INLINE_FUT_WORDS];
            // SAFETY: Size and alignment of `Fut` fit inside `buf`.
            unsafe {
                buf.as_mut_ptr().cast::<Fut>().write(fut);
            }
            return Self {
                storage: InlineGrpcFutureStorage::Inline {
                    buf,
                    poll_fn: poll_inline_grpc_future::<Fut>,
                    drop_fn: drop_inline_grpc_future::<Fut>,
                },
                _pinned: PhantomPinned,
            };
        }
        Self {
            storage: InlineGrpcFutureStorage::Heap(Box::pin(fut)),
            _pinned: PhantomPinned,
        }
    }
}

/// Implements [`Future`] for [`InlineGrpcFuture`] dispatching inline or heap-boxed polls.
impl Future for InlineGrpcFuture {
    type Output = Result<Vec<u8>, GrpcError>;

    /// Polls the underlying concrete future without moving inline storage.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - Pinned future handle.
    /// - `&mut task::Context<'_>` - Async task wakeup context.
    ///
    /// # Returns
    ///
    /// - `Poll<Self::Output>` - Ready result or pending status.
    #[inline(always)]
    fn poll(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<Self::Output> {
        let this: &mut Self = unsafe { self.get_unchecked_mut() };
        let Self { storage, .. } = this;
        match storage {
            InlineGrpcFutureStorage::Inline { buf, poll_fn, .. } => unsafe {
                poll_fn(buf.as_mut_ptr().cast::<u8>(), cx)
            },
            InlineGrpcFutureStorage::Heap(fut) => fut.as_mut().poll(cx),
        }
    }
}

/// Drops any concrete future stored inline inside [`InlineGrpcFuture`].
impl Drop for InlineGrpcFuture {
    /// Invokes the monomorphized destructor for inline futures; heap futures drop automatically.
    #[inline(always)]
    fn drop(&mut self) {
        let Self { storage, .. } = self;
        if let InlineGrpcFutureStorage::Inline { buf, drop_fn, .. } = storage {
            unsafe {
                drop_fn(buf.as_mut_ptr().cast::<u8>());
            }
        }
    }
}

/// Default construction for [`GrpcRouter`].
impl Default for GrpcRouter {
    /// Constructs an empty [`GrpcRouter`].
    fn default() -> Self {
        Self {
            small_methods: Vec::new(),
            small_len_mask: 0,
            methods: HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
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

    /// Inserts a boxed unary gRPC handler into the small-linear and hash tables.
    ///
    /// # Arguments
    ///
    /// - `String` - Full gRPC method path.
    /// - `FastGrpcHandler` - Boxed unary handler.
    fn register_inner(&mut self, path_str: String, boxed: FastGrpcHandler) {
        let Self {
            small_methods,
            small_len_mask,
            methods,
            ..
        } = self;
        methods.insert(path_str.clone(), Arc::clone(&boxed));
        if methods.len() <= GRPC_SMALL_METHODS_LIMIT {
            *small_len_mask |= 1u64 << ((path_str.len() & 63) as u32);
            let last_byte: u8 = path_str.as_bytes().last().copied().unwrap_or(0);
            if let Some((_, _, slot)) = small_methods
                .iter_mut()
                .find(|(_, existing, _): &&mut (u8, String, FastGrpcHandler)| existing == &path_str)
            {
                *slot = boxed;
            } else {
                small_methods.push((last_byte, path_str, boxed));
            }
        } else {
            small_methods.clear();
            *small_len_mask = 0;
        }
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
        let path_str: String = path.into();
        let boxed: FastGrpcHandler =
            Arc::new(move |payload: Vec<u8>| InlineGrpcFuture::new(handler(payload)));
        self.register_inner(path_str, boxed);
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
    /// - `Option<&FastGrpcHandler>` - Borrowed handler if registered.
    #[inline(always)]
    fn find_handler(&self, path: &str) -> Option<&FastGrpcHandler> {
        let Self {
            small_methods,
            small_len_mask,
            methods,
            ..
        } = self;
        if !small_methods.is_empty() {
            let pbytes: &[u8] = path.as_bytes();
            let plen: usize = pbytes.len();
            if (*small_len_mask & (1u64 << ((plen & 63) as u32))) == 0 {
                return None;
            }
            let last: u8 = if plen > 0 { pbytes[plen - 1] } else { 0 };
            for (r_last, registered, handler) in small_methods {
                if *r_last == last && registered.len() == plen && registered.as_bytes() == pbytes {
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
        let encoded: Result<Vec<u8>, GrpcError> = outcome.and_then(|resp_payload: Vec<u8>| {
            if resp_payload.len() > config.get_max_message_size() {
                return Err(GrpcError::new(
                    GrpcStatus::ResourceExhausted,
                    ERR_GRPC_MSG_TOO_LARGE,
                ));
            }
            let compression: Compress = config.get_compression();
            if matches!(compression, Compress::Unknown) {
                encode_uncompressed_payload(resp_payload)
            } else {
                GrpcFrame::new(resp_payload).encode(compression)
            }
        });
        match encoded {
            Ok(wire) => (GrpcStatus::Ok, String::new(), wire),
            Err(err) => (err.get_status(), err.encoded_message(), Vec::new()),
        }
    }
}

/// Inherent implementation of [`GrpcPlugin`].
impl GrpcPlugin {
    /// Parses a gRPC `grpc-timeout` header value (`<1..8 digits><H|M|S|m|u|n>`) into a [`Duration`].
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `grpc-timeout` header value.
    ///
    /// # Returns
    ///
    /// - `Option<Duration>` - Parsed timeout duration, or `None` when malformed.
    #[inline]
    pub fn parse_grpc_timeout(raw: &str) -> Option<Duration> {
        let mut bytes: &[u8] = raw.as_bytes();
        let mut len: usize = bytes.len();
        if len == 0 {
            return None;
        }
        if bytes[0] <= b' ' || bytes[len - 1] <= b' ' {
            bytes = raw.trim_ascii().as_bytes();
            len = bytes.len();
        }
        if !(2..=9).contains(&len) {
            return None;
        }
        let unit: u8 = bytes[len - 1];
        let mut value: u32 = 0;
        let mut i: usize = 0;
        let digit_len: usize = len - 1;
        while i < digit_len {
            let d: u8 = bytes[i].wrapping_sub(ASCII_ZERO);
            if d > 9 {
                return None;
            }
            value = value * 10 + u32::from(d);
            i += 1;
        }
        let v64: u64 = u64::from(value);
        match unit {
            TIMEOUT_UNIT_HOURS => Some(Duration::from_secs(v64 * 3600)),
            TIMEOUT_UNIT_MINUTES => Some(Duration::from_secs(v64 * 60)),
            TIMEOUT_UNIT_SECONDS => Some(Duration::from_secs(v64)),
            TIMEOUT_UNIT_MILLIS => Some(Duration::from_millis(v64)),
            TIMEOUT_UNIT_MICROS => Some(Duration::from_micros(v64)),
            TIMEOUT_UNIT_NANOS => Some(Duration::from_nanos(v64)),
            _ => None,
        }
    }

    /// Percent-encodes a gRPC status message per the gRPC over HTTP/2 specification.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw UTF-8 status message.
    ///
    /// # Returns
    ///
    /// - `String` - Wire-safe percent-encoded header value.
    #[inline]
    pub fn percent_encode_grpc_message(raw: &str) -> String {
        let bytes: &[u8] = raw.as_bytes();
        let Some(start_escape) = find_first_grpc_unsafe(bytes) else {
            return raw.to_owned();
        };
        let len: usize = bytes.len();
        if len * 3 <= GRPC_MSG_STACK_CAP {
            let mut stack: [MaybeUninit<u8>; GRPC_MSG_STACK_CAP] =
                [const { MaybeUninit::uninit() }; GRPC_MSG_STACK_CAP];
            let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
            let lut: *const u8 = GRPC_HEX_UPPER_PAIR_LUT.as_ptr();
            // SAFETY: Worst-case encoded length is `len * 3 <= GRPC_MSG_STACK_CAP` and output is pure ASCII.
            unsafe {
                ptr::copy_nonoverlapping(bytes.as_ptr(), dst, start_escape);
                let mut out_off: usize = start_escape;
                let mut idx: usize = start_escape;
                loop {
                    let byte: u8 = bytes[idx];
                    dst.add(out_off).write(ASCII_PERCENT);
                    ptr::copy_nonoverlapping(lut.add((byte as usize) * 2), dst.add(out_off + 1), 2);
                    out_off += 3;
                    idx += 1;
                    if idx >= len {
                        break;
                    }
                    match find_first_grpc_unsafe(&bytes[idx..]) {
                        Some(rel) => {
                            if rel > 0 {
                                ptr::copy_nonoverlapping(
                                    bytes.as_ptr().add(idx),
                                    dst.add(out_off),
                                    rel,
                                );
                                out_off += rel;
                                idx += rel;
                            }
                        }
                        None => {
                            let rem: usize = len - idx;
                            ptr::copy_nonoverlapping(
                                bytes.as_ptr().add(idx),
                                dst.add(out_off),
                                rem,
                            );
                            out_off += rem;
                            break;
                        }
                    }
                }
                return from_utf8_unchecked(from_raw_parts(dst.cast_const(), out_off)).to_owned();
            }
        }
        let mut out: Vec<u8> = Vec::with_capacity(len + 16);
        out.extend_from_slice(&bytes[..start_escape]);
        let mut idx: usize = start_escape;
        loop {
            let byte: u8 = bytes[idx];
            let pair: usize = (byte as usize) * 2;
            out.push(ASCII_PERCENT);
            out.push(GRPC_HEX_UPPER_PAIR_LUT[pair]);
            out.push(GRPC_HEX_UPPER_PAIR_LUT[pair + 1]);
            idx += 1;
            if idx >= len {
                break;
            }
            match find_first_grpc_unsafe(&bytes[idx..]) {
                Some(rel) => {
                    if rel > 0 {
                        out.extend_from_slice(&bytes[idx..idx + rel]);
                        idx += rel;
                    }
                }
                None => {
                    out.extend_from_slice(&bytes[idx..]);
                    break;
                }
            }
        }
        unsafe { String::from_utf8_unchecked(out) }
    }

    /// Reports whether a `Content-Type` header value matches `application/grpc` (or `+proto`/`+json`).
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `Content-Type` header value.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the media type is gRPC.
    #[inline]
    pub fn is_grpc_content_type(content_type: &str) -> bool {
        let mut bytes: &[u8] = content_type.as_bytes();
        if bytes.is_empty() {
            return false;
        }
        if bytes[0] <= b' ' {
            while !bytes.is_empty() && bytes[0].is_ascii_whitespace() {
                bytes = &bytes[1..];
            }
        }
        if bytes.len() < 16 {
            return false;
        }
        // SAFETY: `bytes.len() >= 16`, so an unaligned 16-byte load is always in bounds.
        let head: u128 = unsafe { ptr::read_unaligned(bytes.as_ptr().cast::<u128>()) };
        if (head | GRPC_CT_CASE_MASK_U128) != GRPC_CT_PREFIX_U128 {
            return false;
        }
        if bytes.len() == 16 {
            return true;
        }
        let next: u8 = bytes[16];
        if next == ASCII_PLUS || next == ASCII_SEMICOLON {
            return true;
        }
        if next.is_ascii_whitespace() {
            let mut rest: &[u8] = &bytes[17..];
            while !rest.is_empty() && rest[0].is_ascii_whitespace() {
                rest = &rest[1..];
            }
            return rest.is_empty() || rest[0] == ASCII_SEMICOLON;
        }
        false
    }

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
        let grpc_hdrs: GrpcRequestHeaders<'_> = extract_grpc_headers(req);
        let is_grpc: bool = grpc_hdrs
            .content_type
            .is_some_and(GrpcPlugin::is_grpc_content_type);
        if !is_grpc {
            return Status::Continue;
        }
        if !req.get_method().is_post() {
            let is_http1_1: bool = req.get_version().is_http1_1();
            ctx.get_mut_response()
                .set_status_code(HttpStatus::MethodNotAllowed.code())
                .set_body(&[] as &[u8]);
            if is_http1_1 {
                let _: Result<(), ResponseError> = stream.try_send(GRPC_WIRE_405).await;
                return Status::Reject;
            }
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
            return Status::Reject;
        }
        let req_encoding: Compress = parse_grpc_encoding(grpc_hdrs.grpc_encoding);
        let deadline: Option<Duration> = grpc_hdrs
            .grpc_timeout
            .and_then(GrpcPlugin::parse_grpc_timeout);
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
        let can_fast_wire: bool = ctx.get_request().get_version().is_http1_1()
            && ctx.get_response().get_headers().is_empty()
            && encoded_msg.is_empty()
            && matches!(config.get_compression(), Compress::Unknown);
        if can_fast_wire {
            let mut stack: [MaybeUninit<u8>; GRPC_WIRE_STACK_CAP] =
                [const { MaybeUninit::uninit() }; GRPC_WIRE_STACK_CAP];
            if let Some(wire_slice) =
                format_http11_grpc_wire_stack(status.code_str(), &wire_body, &mut stack)
            {
                let _: Result<(), ResponseError> = stream.try_send(wire_slice).await;
                return Status::Reject;
            }
            let wire: Vec<u8> = build_http11_grpc_wire(status.code_str(), &wire_body);
            let _: Result<(), ResponseError> = stream.try_send(&wire).await;
            return Status::Reject;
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
        if !request_header_back(req, CONTENT_TYPE).is_some_and(GrpcPlugin::is_grpc_content_type) {
            return Some(Status::Continue);
        }
        None
    }
}
