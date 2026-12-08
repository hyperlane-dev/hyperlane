use super::*;

/// Default construction for [`CompressConfig`].
impl Default for CompressConfig {
    /// Builds the configuration with the default body length threshold.
    ///
    /// # Returns
    ///
    /// - `Self` - The configuration the middleware works from by default.
    fn default() -> Self {
        Self::new(DEFAULT_MIN_LENGTH)
    }
}

/// Inherent implementation of [`CompressConfig`].
impl CompressConfig {
    /// Builds the configuration from a body length threshold.
    ///
    /// # Arguments
    ///
    /// - `usize` - The body length below which a response is answered without a
    ///   content coding.
    ///
    /// # Returns
    ///
    /// - `Self` - The configuration.
    pub fn new(min_length: usize) -> Self {
        Self { min_length }
    }

    /// The body length below which a response is answered without a content coding.
    ///
    /// # Returns
    ///
    /// - `usize` - The threshold.
    pub fn get_min_length(&self) -> usize {
        self.min_length
    }

    /// Updates the body length threshold in place.
    ///
    /// # Arguments
    ///
    /// - `usize` - New minimum response body length for compression.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for fluent chaining.
    pub fn set_min_length(&mut self, min_length: usize) -> &mut Self {
        self.min_length = min_length;
        self
    }

    /// Returns a copy of this configuration with an updated body length threshold.
    ///
    /// # Arguments
    ///
    /// - `usize` - New minimum response body length for compression.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_min_length(mut self, min_length: usize) -> Self {
        self.set_min_length(min_length);
        self
    }
}

/// Inherent implementation of [`CompressMiddleware`].
impl CompressMiddleware {
    /// Installs the configuration the middleware works from.
    ///
    /// The configuration is process wide, because the framework registers a
    /// middleware by its type and a hook is built per request rather than per
    /// server, so a server cannot carry a configuration of its own.
    ///
    /// # Arguments
    ///
    /// - `CompressConfig` - The configuration to work from.
    ///
    /// # Returns
    ///
    /// - `Result<(), String>` - Nothing, or the reason the configuration was refused.
    pub fn init(config: CompressConfig) -> Result<(), String> {
        CONFIG
            .set(config)
            .map_err(|_: CompressConfig| COMPRESS_CONFIG_ALREADY_SET.to_owned())
    }

    /// Returns the installed global [`CompressConfig`], when [`CompressMiddleware::init`] was called.
    ///
    /// # Returns
    ///
    /// - `Option<&'static CompressConfig>` - Installed configuration, or `None`.
    pub fn get() -> Option<&'static CompressConfig> {
        CONFIG.get()
    }

    /// The configuration the middleware works from.
    ///
    /// # Returns
    ///
    /// - `CompressConfig` - The installed configuration, or the default one.
    #[inline(always)]
    fn config() -> CompressConfig {
        CONFIG.get().copied().unwrap_or_default()
    }

    /// Reads the coding the client accepts best out of every `Accept-Encoding` field.
    ///
    /// A request may carry the field more than once, and every occurrence names
    /// the codings the client accepts, so the occurrences are read together.
    ///
    /// # Arguments
    ///
    /// - `&Request` - The request to read the field from.
    ///
    /// # Returns
    ///
    /// - `Option<Compress>` - The coding, or `None` when the client accepts none.
    #[inline(always)]
    fn negotiated_coding(request: &Request) -> Option<Compress> {
        let headers: &RequestHeaders = request.get_headers();
        if headers.is_empty() {
            return None;
        }
        headers
            .get(ACCEPT_ENCODING)
            .and_then(parse_accept_encoding_values)
    }
}

/// Implements [`ServerHook`] for [`CompressMiddleware`].
impl ServerHook for CompressMiddleware {
    /// Builds the middleware.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - The stream the request arrived on.
    /// - `&mut Context` - The context of the request.
    ///
    /// # Returns
    ///
    /// - `Self` - The middleware.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Negotiates the content coding of the response the pipeline is about to send.
    ///
    /// The middleware never writes to the stream: it only declares the coding on
    /// the response, and the response builder applies the coding when the sender
    /// serializes the response. A response that already declares a coding is left
    /// alone, because coding a coded body produces bytes no client can read.
    ///
    /// # Arguments
    ///
    /// - `Self` - The middleware.
    /// - `&mut Stream` - The stream the request arrived on.
    /// - `&mut Context` - The context of the request.
    ///
    /// # Returns
    ///
    /// - `Status` - Whether the pipeline continues.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }

    /// Negotiates content coding synchronously without constructing a future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let response: &Response = ctx.get_response();
        if has_no_body(response.get_status_code())
            || response.get_body().len() < Self::config().get_min_length()
        {
            return Some(Status::Continue);
        }
        let Some(coding) = Self::negotiated_coding(ctx.get_request()) else {
            return Some(Status::Continue);
        };
        let state: u8 = inspect_response_for_compress(ctx.get_response());
        if state == COMPRESS_STATE_SKIP {
            return Some(Status::Continue);
        }
        let response_mut: &mut Response = ctx.get_mut_response();
        if state == COMPRESS_STATE_SET_VARY {
            response_mut.set_headers_batch(&[
                (CONTENT_ENCODING, coding.as_str()),
                (VARY, VARY_ACCEPT_ENCODING),
            ]);
        } else if state == COMPRESS_STATE_ADD_VARY {
            response_mut.set_header(CONTENT_ENCODING, coding.as_str());
            response_mut.add_header(VARY, VARY_ACCEPT_ENCODING);
        } else {
            response_mut.set_header(CONTENT_ENCODING, coding.as_str());
        }
        Some(Status::Continue)
    }
}

/// Debug formatting for [`EntityTag`].
impl Debug for EntityTag {
    /// Formats this entity-tag matching a single-field tuple wrapper.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple(ENTITY_TAG_DEBUG_NAME)
            .field(&self.as_str())
            .finish()
    }
}

/// Inherent implementation of [`EntityTag`].
impl EntityTag {
    /// Writes a 64-bit digest as 16 lowercase hexadecimal ASCII bytes into `dst` using a 2-byte LUT.
    ///
    /// # Arguments
    ///
    /// - `u64` - 64-bit hash digest.
    /// - `&mut [u8]` - Destination slice of at least 16 bytes.
    #[inline(always)]
    fn write_hex_digest(digest: u64, dst: &mut [u8]) {
        let bytes: [u8; 8] = digest.to_be_bytes();
        let p0: [u8; 2] = HEX_ENCODE_PAIRS[bytes[0] as usize];
        let p1: [u8; 2] = HEX_ENCODE_PAIRS[bytes[1] as usize];
        let p2: [u8; 2] = HEX_ENCODE_PAIRS[bytes[2] as usize];
        let p3: [u8; 2] = HEX_ENCODE_PAIRS[bytes[3] as usize];
        let p4: [u8; 2] = HEX_ENCODE_PAIRS[bytes[4] as usize];
        let p5: [u8; 2] = HEX_ENCODE_PAIRS[bytes[5] as usize];
        let p6: [u8; 2] = HEX_ENCODE_PAIRS[bytes[6] as usize];
        let p7: [u8; 2] = HEX_ENCODE_PAIRS[bytes[7] as usize];
        dst[0] = p0[0];
        dst[1] = p0[1];
        dst[2] = p1[0];
        dst[3] = p1[1];
        dst[4] = p2[0];
        dst[5] = p2[1];
        dst[6] = p3[0];
        dst[7] = p3[1];
        dst[8] = p4[0];
        dst[9] = p4[1];
        dst[10] = p5[0];
        dst[11] = p5[1];
        dst[12] = p6[0];
        dst[13] = p6[1];
        dst[14] = p7[0];
        dst[15] = p7[1];
    }

    /// Formats a 64-bit digest into a quoted 18-byte ASCII strong tag without `format!`.
    ///
    /// # Arguments
    ///
    /// - `u64` - 64-bit hash digest.
    ///
    /// # Returns
    ///
    /// - `[u8; 18]` - ASCII bytes `\"<16 lowercase hex digits>\"`.
    #[inline(always)]
    fn format_strong_bytes(digest: u64) -> [u8; 18] {
        let mut buf: [u8; 18] = [BYTE_QUOTE; 18];
        Self::write_hex_digest(digest, &mut buf[1..17]);
        buf
    }

    /// Formats a 64-bit digest into a 20-byte ASCII weak tag (`W/"<16 hex>"`) on the stack.
    ///
    /// # Arguments
    ///
    /// - `u64` - 64-bit hash digest.
    ///
    /// # Returns
    ///
    /// - `[u8; 20]` - ASCII bytes `W/"<16 lowercase hex digits>"`.
    #[inline(always)]
    fn format_weak_bytes(digest: u64) -> [u8; 20] {
        let mut buf: [u8; 20] = [BYTE_QUOTE; 20];
        buf[0] = BYTE_UPPER_W;
        buf[1] = BYTE_SLASH;
        Self::write_hex_digest(digest, &mut buf[3..19]);
        buf
    }

    /// Builds the strong entity-tag of a representation.
    ///
    /// The tag is the quoted hexadecimal digest of the data, so the same data
    /// always produces the same tag, across processes and across restarts.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - The representation to tag.
    ///
    /// # Returns
    ///
    /// - `Self` - The entity-tag.
    #[inline]
    pub fn strong(data: &[u8]) -> Self {
        let mut buf: [u8; 20] = [BYTE_QUOTE; 20];
        Self::write_hex_digest(xxhash3_64_oneshot(data), &mut buf[1..17]);
        Self {
            buf,
            len: STRONG_ETAG_LEN,
        }
    }

    /// Builds a weak entity-tag (`W/"<hex>"`) of a representation per RFC 9110.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - The representation to tag.
    ///
    /// # Returns
    ///
    /// - `Self` - The weak entity-tag.
    #[inline]
    pub fn weak(data: &[u8]) -> Self {
        let buf: [u8; 20] = Self::format_weak_bytes(xxhash3_64_oneshot(data));
        Self {
            buf,
            len: WEAK_ETAG_LEN,
        }
    }

    /// Reports whether this entity-tag carries the weak `W/` prefix.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when weak.
    pub fn is_weak(&self) -> bool {
        self.as_str().starts_with(WEAK_ETAG_PREFIX)
    }

    /// Returns the opaque quoted portion of the tag without any `W/` prefix.
    ///
    /// # Returns
    ///
    /// - `&str` - Opaque quoted tag slice.
    pub fn opaque_tag(&self) -> &str {
        self.as_str()
            .strip_prefix(WEAK_ETAG_PREFIX)
            .unwrap_or(self.as_str())
    }

    /// Performs RFC 9110 §8.8.3.2 weak comparison against `other`.
    ///
    /// # Arguments
    ///
    /// - `&Self` - Other entity-tag to compare.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when opaque tags match.
    pub fn weak_eq(&self, other: &Self) -> bool {
        self.opaque_tag() == other.opaque_tag()
    }

    /// Performs RFC 9110 §8.8.3.2 strong comparison against `other`.
    ///
    /// # Arguments
    ///
    /// - `&Self` - Other entity-tag to compare.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when both tags are strong and opaque tags match.
    pub fn strong_eq(&self, other: &Self) -> bool {
        !self.is_weak() && !other.is_weak() && self.opaque_tag() == other.opaque_tag()
    }

    /// The entity-tag as the `ETag` field carries it.
    ///
    /// # Returns
    ///
    /// - `&str` - The quoted tag.
    #[inline(always)]
    pub fn as_str(&self) -> &str {
        let Self { buf, len } = self;
        unsafe { from_utf8_unchecked(&buf[..usize::from(*len)]) }
    }
}

/// Inherent implementation of [`ConditionalMiddleware`].
impl ConditionalMiddleware {
    /// Finds an existing `ETag` header slice on `response` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&Response` - Response to inspect.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Existing `ETag` header value if declared.
    #[inline]
    fn existing_etag(response: &Response) -> Option<&str> {
        let headers: &ResponseHeaders = response.get_headers();
        if headers.is_empty() {
            return None;
        }
        if let Some(values) = headers.get(ETAG) {
            return values.back().map(String::as_str);
        }
        headers
            .iter()
            .find(|(key, _): &(&String, &VecDeque<String>)| {
                key.len() == ETAG.len() && key.eq_ignore_ascii_case(ETAG)
            })
            .and_then(|(_, values): (&String, &VecDeque<String>)| values.back().map(String::as_str))
    }
}

/// Implements [`ServerHook`] for [`ConditionalMiddleware`].
impl ServerHook for ConditionalMiddleware {
    /// Builds the middleware.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - The stream the request arrived on.
    /// - `&mut Context` - The context of the request.
    ///
    /// # Returns
    ///
    /// - `Self` - The middleware.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Answers a conditional request with `304 Not Modified` while the validator matches.
    ///
    /// Only a safe method can be answered with `304`, because a request that
    /// changes state has to reach the handler whether or not the representation
    /// it addresses still matches. The body is dropped, so the response carries
    /// the status and the representation metadata alone.
    ///
    /// # Arguments
    ///
    /// - `Self` - The middleware.
    /// - `&mut Stream` - The stream the request arrived on.
    /// - `&mut Context` - The context of the request.
    ///
    /// # Returns
    ///
    /// - `Status` - Whether the pipeline continues.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }

    /// Evaluates conditional validators synchronously without constructing a future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let method: &Method = ctx.get_request().get_method();
        if !method.is_get() && !method.is_head() {
            return Some(Status::Continue);
        }
        let status_code: usize = ctx.get_response().get_status_code();
        if !(200..300).contains(&status_code) || has_no_body(status_code) {
            return Some(Status::Continue);
        }
        let req_headers: &RequestHeaders = ctx.get_request().get_headers();
        let inm_values: Option<&VecDeque<String>> = if req_headers.is_empty() {
            None
        } else {
            req_headers.get(IF_NONE_MATCH)
        };
        let matched: bool = if let Some(existing) = Self::existing_etag(ctx.get_response()) {
            match inm_values {
                Some(_) => matches_if_none_match_fast(ctx.get_request(), existing),
                None => return Some(Status::Continue),
            }
        } else {
            let digest: u64 = xxhash3_64_oneshot(ctx.get_response().get_body());
            let buf: [u8; 18] = EntityTag::format_strong_bytes(digest);
            let etag_str: &str = unsafe { from_utf8_unchecked(&buf) };
            let is_match: bool = match inm_values {
                Some(vals) => matches_if_none_match_known_strong(vals, ctx.get_request(), etag_str),
                None => false,
            };
            ctx.get_mut_response().set_header(ETAG, etag_str);
            is_match
        };
        if matched {
            let response: &mut Response = ctx.get_mut_response();
            response.set_status_code(HttpStatus::NotModified.code());
            response.get_mut_body().clear();
        }
        Some(Status::Continue)
    }
}
