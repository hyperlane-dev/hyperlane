use super::*;

/// Construction, fluent builders, and response application for [`ProblemDetails`].
impl ProblemDetails {
    /// Maps an HTTP status code to its standard RFC 9110 reason phrase title.
    ///
    /// # Arguments
    ///
    /// - `usize` - HTTP status code.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Standard title string.
    #[inline]
    pub fn default_title_for_status(status: usize) -> &'static str {
        match status {
            400 => TITLE_BAD_REQUEST,
            401 => TITLE_UNAUTHORIZED,
            403 => TITLE_FORBIDDEN,
            404 => TITLE_NOT_FOUND,
            405 => TITLE_METHOD_NOT_ALLOWED,
            409 => TITLE_CONFLICT,
            413 => TITLE_PAYLOAD_TOO_LARGE,
            422 => TITLE_UNPROCESSABLE_ENTITY,
            429 => TITLE_TOO_MANY_REQUESTS,
            500 => TITLE_INTERNAL_SERVER_ERROR,
            502 => TITLE_BAD_GATEWAY,
            503 => TITLE_SERVICE_UNAVAILABLE,
            504 => TITLE_GATEWAY_TIMEOUT,
            _ => DEFAULT_ERROR_TITLE,
        }
    }

    /// Creates a new [`ProblemDetails`] with `status` and its standard HTTP title.
    ///
    /// # Arguments
    ///
    /// - `HttpStatus` - HTTP error status.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed Problem Details object.
    pub fn from_status(status: HttpStatus) -> Self {
        let code: usize = status.code();
        Self {
            problem_type: ABOUT_BLANK_TYPE.to_owned(),
            title: ProblemDetails::default_title_for_status(code).to_owned(),
            status: code,
            detail: None,
            instance: None,
            extensions: BTreeMap::new(),
        }
    }

    /// Creates a new [`ProblemDetails`] with explicit numeric status code and `title`.
    ///
    /// # Arguments
    ///
    /// - `usize` - HTTP status code.
    /// - `T` - Human-readable title.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed Problem Details object.
    pub fn new<T>(status: usize, title: T) -> Self
    where
        T: Into<String>,
    {
        Self {
            problem_type: ABOUT_BLANK_TYPE.to_owned(),
            title: title.into(),
            status,
            detail: None,
            instance: None,
            extensions: BTreeMap::new(),
        }
    }

    /// Sets the RFC 9457 `type` URI reference.
    ///
    /// # Arguments
    ///
    /// - `S` - Problem type URI.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated Problem Details.
    pub fn with_type<S>(mut self, problem_type: S) -> Self
    where
        S: Into<String>,
    {
        self.set_problem_type(problem_type.into());
        self
    }

    /// Sets the `detail` explanation string.
    ///
    /// # Arguments
    ///
    /// - `S` - Detailed explanation for this error occurrence.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated Problem Details.
    pub fn with_detail<S>(mut self, detail: S) -> Self
    where
        S: Into<String>,
    {
        self.set_detail(Some(detail.into()));
        self
    }

    /// Sets the `instance` URI reference.
    ///
    /// # Arguments
    ///
    /// - `S` - Instance URI (typically the request path or trace URI).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated Problem Details.
    pub fn with_instance<S>(mut self, instance: S) -> Self
    where
        S: Into<String>,
    {
        self.set_instance(Some(instance.into()));
        self
    }

    /// Attaches a custom top-level JSON extension member.
    ///
    /// # Arguments
    ///
    /// - `K` - Extension key name.
    /// - `Value` - JSON extension value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated Problem Details.
    pub fn with_extension<K>(mut self, key: K, value: Value) -> Self
    where
        K: Into<String>,
    {
        let _: Option<Value> = self.get_mut_extensions().insert(key.into(), value);
        self
    }

    /// Serializes this [`ProblemDetails`] into UTF-8 JSON bytes.
    ///
    /// # Returns
    ///
    /// - `Vec<u8>` - JSON bytes.
    #[inline]
    pub fn to_json_bytes(&self) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        self.write_json_into(&mut out);
        out
    }

    /// Writes this [`ProblemDetails`] JSON directly into `out` with an optional `instance` override.
    ///
    /// # Arguments
    ///
    /// - `Option<&[u8]>` - Optional instance URI override used when `self.instance` is `None`.
    /// - `&mut Vec<u8>` - Destination JSON byte buffer.
    #[inline]
    fn write_json_with_instance_into(&self, instance_override: Option<&[u8]>, out: &mut Vec<u8>) {
        let Self {
            problem_type,
            title,
            status,
            detail,
            instance,
            extensions,
        } = self;
        let eff_instance: Option<&[u8]> =
            instance.as_deref().map(str::as_bytes).or(instance_override);
        write_problem_json_into(
            &ProblemJsonParts {
                type_base_json_prefix: None,
                problem_type,
                title,
                status: *status,
                detail: detail.as_deref().map(str::as_bytes),
                instance: eff_instance,
                extensions: Some(extensions),
            },
            out,
        );
    }

    /// Writes this [`ProblemDetails`] JSON directly into `out`.
    ///
    /// # Arguments
    ///
    /// - `&mut Vec<u8>` - Destination JSON byte buffer.
    #[inline]
    fn write_json_into(&self, out: &mut Vec<u8>) {
        self.write_json_with_instance_into(None, out);
    }

    /// Writes this [`ProblemDetails`] directly into a Hyperlane [`Response`].
    ///
    /// # Arguments
    ///
    /// - `&mut Response` - Target HTTP response.
    #[inline]
    pub fn write_to_response(&self, response: &mut Response) {
        response.set_status_code(self.get_status());
        set_content_type_problem_json(response.get_mut_headers());
        let body: &mut Vec<u8> = response.get_mut_body();
        body.clear();
        self.write_json_into(body);
    }

    /// Writes this [`ProblemDetails`] into `ctx.get_mut_response()`, automatically filling `instance` from request path if unset.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane context.
    #[inline]
    pub fn apply(&self, ctx: &mut Context) {
        if self.try_get_instance().is_some() {
            self.write_to_response(ctx.get_mut_response());
            return;
        }
        let path_bytes: &[u8] = ctx.get_request().get_path().as_bytes();
        let mut stack_path: [MaybeUninit<u8>; STACK_COPY_CAP] =
            [const { MaybeUninit::uninit() }; STACK_COPY_CAP];
        let heap_path: Vec<u8>;
        let path_slice: &[u8] = if path_bytes.len() <= STACK_COPY_CAP {
            unsafe {
                ptr::copy_nonoverlapping(
                    path_bytes.as_ptr(),
                    stack_path.as_mut_ptr().cast::<u8>(),
                    path_bytes.len(),
                );
                slice::from_raw_parts(stack_path.as_ptr().cast::<u8>(), path_bytes.len())
            }
        } else {
            heap_path = path_bytes.to_vec();
            &heap_path
        };
        let response: &mut Response = ctx.get_mut_response();
        response.set_status_code(self.get_status());
        set_content_type_problem_json(response.get_mut_headers());
        let body: &mut Vec<u8> = response.get_mut_body();
        body.clear();
        self.write_json_with_instance_into(Some(path_slice), body);
    }
}

/// Default construction for [`ProblemDetailsConfig`].
impl Default for ProblemDetailsConfig {
    /// Builds a default config enabling auto-normalization, request `instance`, and `5xx` detail masking.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            auto_normalize: true,
            include_instance: true,
            type_base_uri: None,
            mask_server_error_details: true,
        }
    }
}

/// Fluent builders for [`ProblemDetailsConfig`].
impl ProblemDetailsConfig {
    /// Sets a base URI used to construct `<base>/<status>` problem type URIs.
    ///
    /// # Arguments
    ///
    /// - `S` - Base URI prefix.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_type_base_uri<S>(mut self, base_uri: S) -> Self
    where
        S: Into<String>,
    {
        self.set_type_base_uri(Some(base_uri.into()));
        self
    }

    /// Configures whether raw `5xx` plain-text bodies are hidden during auto-normalization.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to mask `5xx` details.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mask_server_error_details(mut self, mask: bool) -> Self {
        self.set_mask_server_error_details(mask);
        self
    }
}

/// Normalization engine for [`ProblemDetailsPlugin`].
impl ProblemDetailsPlugin {
    /// Compiles a standalone [`ProblemDetailsPlugin`] from `config`.
    ///
    /// # Arguments
    ///
    /// - `ProblemDetailsConfig` - Problem Details configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled plugin.
    pub fn new(config: ProblemDetailsConfig) -> Self {
        let type_base_json_prefix: Option<Box<[u8]>> = config
            .try_get_type_base_uri()
            .as_ref()
            .map(|u: &String| u.trim().trim_end_matches('/'))
            .filter(|u: &&str| !u.is_empty())
            .map(|base: &str| {
                let mut prefix: Vec<u8> = Vec::with_capacity(JSON_TYPE_KEY.len() + base.len() + 2);
                prefix.extend_from_slice(JSON_TYPE_KEY);
                prefix.push(BYTE_QUOTE);
                write_json_escaped_inner(base.as_bytes(), &mut prefix);
                prefix.push(BYTE_SLASH);
                prefix.into_boxed_slice()
            });
        Self {
            config,
            type_base_json_prefix,
        }
    }

    /// Initializes the global [`ProblemDetailsPlugin`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `ProblemDetailsConfig` - Configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the global plugin.
    pub fn init(config: ProblemDetailsConfig) -> &'static Self {
        PROBLEM_DETAILS_PLUGIN.get_or_init(|| Self::new(config))
    }

    /// Returns the initialized global [`ProblemDetailsPlugin`], if configured.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        PROBLEM_DETAILS_PLUGIN.get()
    }

    /// Normalizes a `4xx`/`5xx` response in `ctx` into `application/problem+json` if eligible.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the response was converted to RFC 9457 JSON.
    #[inline(always)]
    pub fn normalize_context(&self, ctx: &mut Context) -> bool {
        let Self { config, .. } = self;
        if !config.get_auto_normalize() {
            return false;
        }
        let status: usize = ctx.get_response().get_status_code();
        if status < 400 {
            return false;
        }
        self.normalize_context_slow(ctx, status)
    }

    /// Outlined slow path converting eligible `4xx`/`5xx` responses into RFC 9457 `application/problem+json`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    /// - `usize` - Error HTTP status code (`>= 400`).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the response was converted to RFC 9457 JSON.
    #[cold]
    #[inline(never)]
    fn normalize_context_slow(&self, ctx: &mut Context, status: usize) -> bool {
        let Self {
            config,
            type_base_json_prefix,
            ..
        } = self;
        let resp_headers: &ResponseHeaders = ctx.get_response().get_headers();
        if let Some(ct) = find_content_type_back(resp_headers) {
            let trimmed: &str = ct.trim();
            if trimmed.len() >= PROBLEM_JSON_PREFIX.len()
                && trimmed.as_bytes()[..PROBLEM_JSON_PREFIX.len()]
                    .eq_ignore_ascii_case(PROBLEM_JSON_PREFIX.as_bytes())
            {
                return false;
            }
            let is_plain: bool = trimmed.len() >= TEXT_PLAIN_PREFIX.len()
                && trimmed.as_bytes()[..TEXT_PLAIN_PREFIX.len()]
                    .eq_ignore_ascii_case(TEXT_PLAIN_PREFIX.as_bytes());
            if !is_plain && !ctx.get_response().get_body().is_empty() {
                return false;
            }
        }
        let mut detail_stack: [MaybeUninit<u8>; STACK_COPY_CAP] =
            [const { MaybeUninit::uninit() }; STACK_COPY_CAP];
        let detail_heap: Vec<u8>;
        let detail_bytes: Option<&[u8]> = if status >= 500 && config.get_mask_server_error_details()
        {
            None
        } else {
            let body: &[u8] = ctx.get_response().get_body();
            if body.is_empty() {
                None
            } else {
                let trimmed_opt: Option<&[u8]> = if body.is_ascii() {
                    Some(body.trim_ascii())
                } else {
                    from_utf8(body)
                        .ok()
                        .map(|text: &str| text.trim().as_bytes())
                };
                match trimmed_opt {
                    Some(tb) if !tb.is_empty() => {
                        if tb.len() <= STACK_COPY_CAP {
                            unsafe {
                                ptr::copy_nonoverlapping(
                                    tb.as_ptr(),
                                    detail_stack.as_mut_ptr().cast::<u8>(),
                                    tb.len(),
                                );
                                Some(slice::from_raw_parts(
                                    detail_stack.as_ptr().cast::<u8>(),
                                    tb.len(),
                                ))
                            }
                        } else {
                            detail_heap = tb.to_vec();
                            Some(&detail_heap)
                        }
                    }
                    _ => None,
                }
            }
        };
        let mut instance_stack: [MaybeUninit<u8>; STACK_COPY_CAP] =
            [const { MaybeUninit::uninit() }; STACK_COPY_CAP];
        let instance_heap: Vec<u8>;
        let instance_bytes: Option<&[u8]> = if config.get_include_instance() {
            let pb: &[u8] = ctx.get_request().get_path().as_bytes();
            if pb.len() <= STACK_COPY_CAP {
                unsafe {
                    ptr::copy_nonoverlapping(
                        pb.as_ptr(),
                        instance_stack.as_mut_ptr().cast::<u8>(),
                        pb.len(),
                    );
                    Some(slice::from_raw_parts(
                        instance_stack.as_ptr().cast::<u8>(),
                        pb.len(),
                    ))
                }
            } else {
                instance_heap = pb.to_vec();
                Some(&instance_heap)
            }
        } else {
            None
        };
        let response: &mut Response = ctx.get_mut_response();
        set_content_type_problem_json(response.get_mut_headers());
        let out_body: &mut Vec<u8> = response.get_mut_body();
        out_body.clear();
        write_problem_json_into(
            &ProblemJsonParts {
                type_base_json_prefix: type_base_json_prefix.as_deref(),
                problem_type: ABOUT_BLANK_TYPE,
                title: ProblemDetails::default_title_for_status(status),
                status,
                detail: detail_bytes,
                instance: instance_bytes,
                extensions: None,
            },
            out_body,
        );
        true
    }
}

/// Implements [`ServerHook`] for [`ProblemDetailsHook`].
impl ServerHook for ProblemDetailsHook {
    /// Constructs a per-response [`ProblemDetailsHook`].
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

    /// Synchronously normalizes bare `4xx`/`5xx` responses and skips `2xx`/`3xx` responses without async futures.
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
        let Some(plugin) = ProblemDetailsPlugin::get() else {
            return Some(Status::Continue);
        };
        let _: bool = plugin.normalize_context(ctx);
        Some(Status::Continue)
    }

    /// Converts bare `4xx`/`5xx` error responses into structured RFC 9457 `application/problem+json`.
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
