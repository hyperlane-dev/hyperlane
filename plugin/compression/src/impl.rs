use super::*;

/// Default construction for [`CompressionConfig`].
impl Default for CompressionConfig {
    /// Constructs a full-duplex compression config with `1024`-byte threshold and `16 MiB` decode cap.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            decompress_requests: true,
            reject_unknown_encoding: true,
            max_decompressed_bytes: DEFAULT_MAX_DECOMPRESSED_BYTES,
            compress_responses: true,
            min_body_bytes: DEFAULT_MIN_COMPRESS_BYTES,
            enable_brotli: true,
            enable_gzip: true,
            enable_deflate: true,
            skip_mime_prefixes: DEFAULT_SKIP_MIME_PREFIXES
                .iter()
                .map(|s: &&str| (*s).to_owned())
                .collect(),
        }
    }
}

/// Fluent builder helpers for [`CompressionConfig`].
impl CompressionConfig {
    /// Enables or disables inbound request body decompression.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable request decompression.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_decompress_requests(mut self, enabled: bool) -> Self {
        self.set_decompress_requests(enabled);
        self
    }

    /// Sets the maximum decompressed request body size in bytes.
    ///
    /// # Arguments
    ///
    /// - `usize` - Upper bound on decompressed bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_decompressed_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_decompressed_bytes(max_bytes);
        self
    }

    /// Sets the minimum response body length eligible for compression.
    ///
    /// # Arguments
    ///
    /// - `usize` - Minimum body size in bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_min_body_bytes(mut self, min_bytes: usize) -> Self {
        self.set_min_body_bytes(min_bytes);
        self
    }

    /// Enables or disables Brotli, Gzip, and Deflate response codecs.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable Brotli.
    /// - `bool` - Enable Gzip.
    /// - `bool` - Enable Deflate.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_codecs(mut self, brotli: bool, gzip: bool, deflate: bool) -> Self {
        self.set_enable_brotli(brotli)
            .set_enable_gzip(gzip)
            .set_enable_deflate(deflate);
        self
    }
}

/// Request decompression and response negotiation methods for [`CompressionPlugin`].
impl CompressionPlugin {
    /// Compiles a standalone [`CompressionPlugin`] from `config`.
    ///
    /// # Arguments
    ///
    /// - `CompressionConfig` - Compression configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled compression plugin.
    pub fn new(config: CompressionConfig) -> Self {
        let raw_skip_mime: Vec<String> = config
            .get_skip_mime_prefixes()
            .iter()
            .map(|s: &String| s.trim().to_ascii_lowercase())
            .filter(|s: &String| !s.is_empty())
            .collect();
        let mime_idx: MimeFilterIndex = build_mime_filter_index(raw_skip_mime);
        let mut r415: Response = Response::default();
        r415.set_status_code(HttpStatus::UnsupportedMediaType.code())
            .set_header(CONTENT_TYPE, DEFAULT_ERROR_CONTENT_TYPE)
            .set_body(DEFAULT_UNSUPPORTED_ENCODING_BODY);
        let unsupported_wire: Vec<u8> = r415.build();
        let mut r413: Response = Response::default();
        r413.set_status_code(HttpStatus::PayloadTooLarge.code())
            .set_header(CONTENT_TYPE, DEFAULT_ERROR_CONTENT_TYPE)
            .set_body(DEFAULT_DECOMPRESS_LIMIT_BODY);
        let limit_wire: Vec<u8> = r413.build();
        let decompress_requests: bool = config.get_decompress_requests();
        let reject_unknown_encoding: bool = config.get_reject_unknown_encoding();
        let max_decompressed_bytes: usize = config.get_max_decompressed_bytes();
        let compress_responses: bool = config.get_compress_responses();
        let min_body_bytes: usize = config.get_min_body_bytes();
        let enable_brotli: bool = config.get_enable_brotli();
        let enable_gzip: bool = config.get_enable_gzip();
        let enable_deflate: bool = config.get_enable_deflate();
        let any_codec_enabled: bool = enable_brotli || enable_gzip;
        let any_codec_enabled: bool = any_codec_enabled || enable_deflate;
        Self {
            decompress_requests,
            reject_unknown_encoding,
            max_decompressed_bytes,
            compress_responses,
            min_body_bytes,
            enable_brotli,
            enable_gzip,
            enable_deflate,
            any_codec_enabled,
            skip_mime_lower: mime_idx.prefixes,
            skip_mime_first_mask: mime_idx.first_mask,
            skip_mime_buckets: mime_idx.buckets,
            skip_mime_app_byte12_mask: mime_idx.app_byte12_mask,
            skip_mime_app_has_short: mime_idx.app_has_short,
            skip_mime_min_len: mime_idx.min_len,
            unsupported_wire,
            limit_wire,
        }
    }

    /// Initializes the global [`CompressionPlugin`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `CompressionConfig` - Compression configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the global plugin.
    pub fn init(config: CompressionConfig) -> &'static Self {
        COMPRESSION_PLUGIN.get_or_init(|| Self::new(config))
    }

    /// Returns the initialized global [`CompressionPlugin`], if configured.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        COMPRESSION_PLUGIN.get()
    }

    /// Decompresses `request` in place when it carries a supported `Content-Encoding`.
    ///
    /// # Arguments
    ///
    /// - `&mut Request` - Incoming mutable HTTP request.
    ///
    /// # Returns
    ///
    /// - `Result<bool, HttpStatus>` - `Ok(true)` if decompressed, `Ok(false)` if untouched, or `Err(413 | 415)`.
    pub fn decompress_request(&self, request: &mut Request) -> Result<bool, HttpStatus> {
        let Self {
            decompress_requests,
            reject_unknown_encoding,
            max_decompressed_bytes,
            ..
        } = self;
        if !*decompress_requests
            || request.get_body().is_empty()
            || request.get_headers().is_empty()
        {
            return Ok(false);
        }
        let codec: Compress = {
            let Some(raw) = find_request_header_back(request.get_headers(), CONTENT_ENCODING)
            else {
                return Ok(false);
            };
            let trimmed: &str = raw.trim_ascii();
            let tb: &[u8] = trimmed.as_bytes();
            match tb.len() {
                0 => return Ok(false),
                2 if tb.eq_ignore_ascii_case(BR_TOKEN_BYTES) => Compress::Br,
                4 if tb.eq_ignore_ascii_case(GZIP_TOKEN_BYTES) => Compress::Gzip,
                7 if tb.eq_ignore_ascii_case(DEFLATE_TOKEN_BYTES) => Compress::Deflate,
                8 if tb.eq_ignore_ascii_case(CONTENT_ENCODING_IDENTITY.as_bytes()) => {
                    return Ok(false);
                }
                _ => trimmed.parse::<Compress>().unwrap_or_default(),
            }
        };
        if codec.is_unknown() {
            if *reject_unknown_encoding {
                return Err(HttpStatus::UnsupportedMediaType);
            }
            return Ok(false);
        }
        let max_bytes: usize = *max_decompressed_bytes;
        if codec == Compress::Gzip && gzip_trailer_exceeds_limit(request.get_body(), max_bytes) {
            return Err(HttpStatus::PayloadTooLarge);
        }
        let decode_buf_hint: usize = if max_bytes > 0 {
            DEFAULT_DECODE_BUFFER_SIZE.min(max_bytes.max(64))
        } else {
            DEFAULT_DECODE_BUFFER_SIZE
        };
        let decoded: Cow<'_, [u8]> = codec.decode(request.get_body(), decode_buf_hint);
        if max_bytes > 0 && decoded.len() > max_bytes {
            return Err(HttpStatus::PayloadTooLarge);
        }
        let owned: Vec<u8> = decoded.into_owned();
        let new_len: usize = owned.len();
        request.set_body(owned);
        let _: Option<VecDeque<String>> = request.get_mut_headers().remove(CONTENT_ENCODING);
        let mut len_buf: MaybeUninit<[u8; USIZE_STACK_BUF_LEN]> = MaybeUninit::uninit();
        let len_str: &str = format_usize_stack(new_len, &mut len_buf);
        let req_headers: &mut RequestHeaders = request.get_mut_headers();
        let cl_slot: Option<&mut VecDeque<String>> =
            if req_headers.capacity() <= SMALL_MAP_CAP_LIMIT {
                let cl_len: usize = CONTENT_LENGTH.len();
                req_headers
                    .iter_mut()
                    .find(|(k, _): &(&String, &mut VecDeque<String>)| {
                        k.len() == cl_len && k.as_str() == CONTENT_LENGTH
                    })
                    .map(|(_, v): (&String, &mut VecDeque<String>)| v)
            } else {
                req_headers.get_mut(CONTENT_LENGTH)
            };
        if let Some(existing) = cl_slot {
            if let Some(slot) = existing.front_mut() {
                slot.clear();
                slot.push_str(len_str);
                existing.truncate(1);
            } else {
                existing.push_back(len_str.to_owned());
            }
        } else {
            let mut cl_deque: VecDeque<String> = VecDeque::with_capacity(1);
            cl_deque.push_back(len_str.to_owned());
            let _: Option<VecDeque<String>> =
                req_headers.insert(CONTENT_LENGTH.to_owned(), cl_deque);
        }
        Ok(true)
    }

    /// Applies response `Content-Encoding` negotiation and `Vary` merging onto `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if a content coding was selected and applied.
    #[inline]
    pub fn apply_response_compression(&self, ctx: &mut Context) -> bool {
        let Self {
            compress_responses,
            min_body_bytes,
            enable_brotli,
            enable_gzip,
            enable_deflate,
            any_codec_enabled,
            skip_mime_lower,
            skip_mime_first_mask,
            skip_mime_buckets,
            skip_mime_app_byte12_mask,
            skip_mime_app_has_short,
            skip_mime_min_len,
            ..
        } = self;
        if !*compress_responses || !*any_codec_enabled {
            return false;
        }
        let response: &Response = ctx.get_response();
        if status_has_no_body(response.get_status_code())
            || response.get_body().len() < *min_body_bytes
        {
            return false;
        }
        let resp_headers: &ResponseHeaders = response.get_headers();
        let mut has_vary: bool = false;
        let mut vary_already_has_ae: bool = false;
        if !resp_headers.is_empty() {
            if resp_headers.capacity() <= SMALL_MAP_CAP_LIMIT {
                for (key, vals) in resp_headers {
                    match key.len() {
                        4 if key.as_str() == VARY => {
                            has_vary = true;
                            vary_already_has_ae = vary_vals_have_accept_encoding(vals);
                        }
                        12 if !skip_mime_lower.is_empty()
                            && key.as_str() == CONTENT_TYPE
                            && vals.back().is_some_and(|ct: &String| {
                                is_mime_excluded_indexed(
                                    ct,
                                    skip_mime_lower,
                                    skip_mime_first_mask,
                                    skip_mime_buckets,
                                    skip_mime_app_byte12_mask,
                                    *skip_mime_app_has_short,
                                    *skip_mime_min_len,
                                )
                            }) =>
                        {
                            return false;
                        }
                        13 if key.as_str() == CACHE_CONTROL
                            && vals.back().is_some_and(|cc: &String| has_no_transform(cc)) =>
                        {
                            return false;
                        }
                        16 if key.as_str() == CONTENT_ENCODING => {
                            return false;
                        }
                        _ => {}
                    }
                }
            } else {
                if resp_headers.contains_key(CONTENT_ENCODING) {
                    return false;
                }
                if let Some(cc) = resp_headers
                    .get(CACHE_CONTROL)
                    .and_then(|vals: &VecDeque<String>| vals.back())
                    && has_no_transform(cc)
                {
                    return false;
                }
                if !skip_mime_lower.is_empty()
                    && let Some(ct) = resp_headers
                        .get(CONTENT_TYPE)
                        .and_then(|vals: &VecDeque<String>| vals.back())
                    && is_mime_excluded_indexed(
                        ct,
                        skip_mime_lower,
                        skip_mime_first_mask,
                        skip_mime_buckets,
                        skip_mime_app_byte12_mask,
                        *skip_mime_app_has_short,
                        *skip_mime_min_len,
                    )
                {
                    return false;
                }
                if let Some(vary_vals) = resp_headers.get(VARY) {
                    has_vary = true;
                    vary_already_has_ae = vary_vals_have_accept_encoding(vary_vals);
                }
            }
        }
        let Some(coding) = negotiate_response_coding(
            ctx.get_request(),
            *enable_brotli,
            *enable_gzip,
            *enable_deflate,
        ) else {
            return false;
        };
        let response_mut: &mut Response = ctx.get_mut_response();
        if !has_vary {
            response_mut.set_headers_batch(&[
                (CONTENT_ENCODING, coding.as_str()),
                (VARY, VARY_ACCEPT_ENCODING),
            ]);
        } else {
            response_mut.set_header(CONTENT_ENCODING, coding.as_str());
            if !vary_already_has_ae {
                ensure_vary_accept_encoding(response_mut);
            }
        }
        true
    }
}

/// Implements [`ServerHook`] for [`CompressionRequestHook`].
impl ServerHook for CompressionRequestHook {
    /// Constructs a per-request [`CompressionRequestHook`].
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

    /// Synchronously decompresses valid inbound request bodies and bypasses uncompressed traffic without async futures.
    ///
    /// Stashes any `413`/`415` rejection status in `ctx` before returning `None` so [`CompressionRequestHook::handle`]
    /// transmits the prebuilt error wire directly without running decompression a second time.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when unconfigured or accepted, or `None` on `413`/`415` error.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = CompressionPlugin::get() else {
            return Some(Status::Continue);
        };
        match plugin.decompress_request(ctx.get_mut_request()) {
            Ok(_) => Some(Status::Continue),
            Err(status) => {
                stash_compression_reject(ctx, status);
                None
            }
        }
    }

    /// Decompresses inbound compressed request bodies with size and codec safety guards.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` on success; `Status::Reject` on `413` or `415`.
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = CompressionPlugin::get() else {
            return Status::Continue;
        };
        if let Some(status) = take_compression_reject(ctx) {
            let CompressionPlugin {
                unsupported_wire,
                limit_wire,
                ..
            } = plugin;
            let wire: &[u8] = if status == HttpStatus::UnsupportedMediaType {
                unsupported_wire
            } else {
                limit_wire
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return Status::Reject;
        }
        match plugin.decompress_request(ctx.get_mut_request()) {
            Ok(_) => Status::Continue,
            Err(HttpStatus::UnsupportedMediaType) => {
                let CompressionPlugin {
                    unsupported_wire, ..
                } = plugin;
                let _: Result<(), ResponseError> = stream.try_send(unsupported_wire).await;
                Status::Reject
            }
            Err(_) => {
                let CompressionPlugin { limit_wire, .. } = plugin;
                let _: Result<(), ResponseError> = stream.try_send(limit_wire).await;
                Status::Reject
            }
        }
    }
}

/// Implements [`ServerHook`] for [`CompressionResponseHook`].
impl ServerHook for CompressionResponseHook {
    /// Constructs a per-response [`CompressionResponseHook`].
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

    /// Synchronously negotiates response content-encoding and ensures `Vary: Accept-Encoding` without async futures.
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
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = CompressionPlugin::get() else {
            return Some(Status::Continue);
        };
        let _: bool = plugin.apply_response_compression(ctx);
        Some(Status::Continue)
    }

    /// Negotiates response content-encoding and ensures `Vary: Accept-Encoding`.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
