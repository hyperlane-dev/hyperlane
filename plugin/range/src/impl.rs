use super::*;

/// Implements [`Display`] for [`RangeError`].
impl Display for RangeError {
    /// Formats the configuration or initialization error message.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMaxRanges(limit) => {
                write!(formatter, "{ERR_INVALID_MAX_RANGES_PREFIX}{limit}")
            }
            Self::InvalidMaxHeaderBytes => formatter.write_str(ERR_INVALID_MAX_HEADER_BYTES),
            Self::InvalidBoundary(val) => {
                write!(formatter, "{ERR_INVALID_BOUNDARY_PREFIX}{val}")
            }
            Self::InvalidPath(path) => write!(formatter, "{ERR_INVALID_PATH_PREFIX}{path}"),
            Self::DuplicatePath(path) => write!(formatter, "{ERR_DUPLICATE_PATH_PREFIX}{path}"),
            Self::AlreadyInitialized => formatter.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`RangeError`].
impl Error for RangeError {}

/// Inherent implementation of [`ByteRange`].
impl ByteRange {
    /// Creates an inclusive byte range (`start..=end`).
    ///
    /// # Arguments
    ///
    /// - `usize` - Inclusive start offset.
    /// - `usize` - Inclusive end offset.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed inclusive byte range.
    #[inline(always)]
    pub fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    /// Returns the number of bytes covered by this inclusive range (`end - start + 1`).
    ///
    /// # Returns
    ///
    /// - `usize` - Inclusive byte length.
    #[inline(always)]
    pub fn len(&self) -> usize {
        self.get_end() - self.get_start() + 1
    }

    /// Always returns `false` because every validated inclusive [`ByteRange`] spans at least one byte.
    ///
    /// # Returns
    ///
    /// - `bool` - Always `false`.
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        false
    }
}

/// Implements [`Default`] for [`RangeConfig`].
impl Default for RangeConfig {
    /// Builds a default `Enabled`-mode range configuration matching `GET`/`HEAD` on all routes.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            mode: RangeMode::Enabled,
            exact_paths: Vec::new(),
            prefix_paths: Vec::new(),
            allowed_methods: METHOD_MASK_GET_HEAD,
            min_body_size: 0,
            max_ranges: DEFAULT_MAX_RANGES,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            advertise_accept_ranges: true,
            boundary: DEFAULT_MULTIPART_BOUNDARY.to_owned(),
            reject_body: DEFAULT_REJECT_416_BODY.to_owned(),
            reject_content_type: DEFAULT_REJECT_416_CONTENT_TYPE.to_owned(),
        }
    }
}

/// Inherent builder implementation of [`RangeConfig`].
impl RangeConfig {
    /// Sets the operating mode (`Enabled` or `Monitor`).
    ///
    /// # Arguments
    ///
    /// - `RangeMode` - Desired operating mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: RangeMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Adds an exact route path to the range scope.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Exact route path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exact_path(mut self, path: impl Into<String>) -> Self {
        self.get_mut_exact_paths().push(path.into());
        self
    }

    /// Adds a segment-bounded prefix route path to the range scope.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Prefix route path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_prefix_path(mut self, path: impl Into<String>) -> Self {
        self.get_mut_prefix_paths().push(path.into());
        self
    }

    /// Sets the bitmask of eligible HTTP methods (`METHOD_BIT_*`).
    ///
    /// # Arguments
    ///
    /// - `u16` - Allowed HTTP method bitmask.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allowed_methods(mut self, mask: u16) -> Self {
        self.set_allowed_methods(mask);
        self
    }

    /// Sets the minimum response body length required before range slicing applies.
    ///
    /// # Arguments
    ///
    /// - `usize` - Minimum body size in bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_min_body_size(mut self, min_body_size: usize) -> Self {
        self.set_min_body_size(min_body_size);
        self
    }

    /// Sets the maximum number of ranges accepted per `Range` header (`1..=MAX_CONFIGURED_RANGES`).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum allowed range specs.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_ranges(mut self, max_ranges: usize) -> Self {
        self.set_max_ranges(max_ranges);
        self
    }

    /// Sets the maximum `Range` header byte length parsed before ignoring.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum header byte length.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_header_bytes(mut self, max_header_bytes: usize) -> Self {
        self.set_max_header_bytes(max_header_bytes);
        self
    }

    /// Controls whether `Accept-Ranges: bytes` is advertised on eligible `200 OK` responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to inject `Accept-Ranges: bytes`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_advertise_accept_ranges(mut self, advertise: bool) -> Self {
        self.set_advertise_accept_ranges(advertise);
        self
    }

    /// Sets the deterministic `multipart/byteranges` boundary string.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Valid boundary string (`1..=70` ASCII token characters).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_boundary(mut self, boundary: impl Into<String>) -> Self {
        self.set_boundary(boundary.into());
        self
    }

    /// Sets the `416 Range Not Satisfiable` response body and `Content-Type`.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Response body text.
    /// - `impl Into<String>` - Response `Content-Type` header value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_response(
        mut self,
        body: impl Into<String>,
        content_type: impl Into<String>,
    ) -> Self {
        self.set_reject_body(body.into());
        self.set_reject_content_type(content_type.into());
        self
    }
}

/// Inherent implementation of [`RangeEngineInner`].
impl RangeEngineInner {
    /// Checks whether `path` falls inside the configured exact or segment-bounded prefix scope.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming normalized request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when range handling applies to `path`.
    #[inline(always)]
    pub(crate) fn matches_route(&self, path: &str) -> bool {
        let Self {
            has_route_scope,
            exact_small,
            exact_paths,
            exact_mask,
            exact_len_mask,
            exact_min_len,
            exact_max_len,
            exact_has_root,
            prefix_rules,
            prefix_mask,
            prefix_min_len,
            prefix_has_root,
            has_prefixes,
            ..
        } = self;
        if !*has_route_scope {
            return true;
        }
        let normalized: &str = if path.len() > 1 && path.as_bytes()[path.len() - 1] == BYTE_SLASH {
            let trimmed: &str = path.trim_end_matches('/');
            if trimmed.is_empty() {
                ROOT_PATH
            } else {
                trimmed
            }
        } else {
            path
        };
        let pb: &[u8] = normalized.as_bytes();
        let plen: usize = pb.len();
        let exact_possible: bool = (*exact_has_root && plen == 1)
            || (plen >= *exact_min_len
                && plen <= *exact_max_len
                && (*exact_len_mask & range_len_bit(plen)) != 0
                && {
                    let b: usize = path_mix_index(pb, *exact_min_len);
                    (exact_mask[b >> 6] & (1u64 << (b & 63))) != 0
                });
        if exact_possible {
            if !exact_small.is_empty() {
                for ep in exact_small.iter() {
                    if ep.len() == plen && ep.as_bytes() == pb {
                        return true;
                    }
                }
            } else if exact_paths.contains_key(normalized) {
                return true;
            }
        }
        if !*has_prefixes {
            return false;
        }
        let prefix_possible: bool = *prefix_has_root
            || (plen >= *prefix_min_len && {
                let b: usize = path_mix_index(pb, *prefix_min_len);
                (prefix_mask[b >> 6] & (1u64 << (b & 63))) != 0
            });
        if !prefix_possible {
            return false;
        }
        for pfx in prefix_rules.iter() {
            if path_matches_prefix_segment(pb, pfx.as_ref()) {
                return true;
            }
        }
        false
    }

    /// Returns a reference to the calling worker's cache-line-aligned telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&RangeTelemetryStripe` - Active telemetry stripe.
    #[inline(always)]
    pub(crate) fn stripe(&self) -> &RangeTelemetryStripe {
        let Self { telemetry, .. } = self;
        &telemetry[current_stripe_index()]
    }
}

/// Inherent implementation of [`RangeEngine`].
impl RangeEngine {
    /// Validates and compiles a [`RangeConfig`] into an immutable zero-allocation-hot-path [`RangeEngine`].
    ///
    /// # Arguments
    ///
    /// - `RangeConfig` - Range middleware configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, RangeError>` - Compiled engine or validation error.
    pub fn compile(config: RangeConfig) -> Result<Self, RangeError> {
        let max_ranges: usize = config.get_max_ranges();
        if max_ranges == 0 || max_ranges > MAX_CONFIGURED_RANGES {
            return Err(RangeError::InvalidMaxRanges(max_ranges));
        }
        let max_header_bytes: usize = config.get_max_header_bytes();
        if max_header_bytes == 0 {
            return Err(RangeError::InvalidMaxHeaderBytes);
        }
        let boundary: &str = config.get_boundary();
        if !is_valid_boundary(boundary) {
            return Err(RangeError::InvalidBoundary(boundary.to_owned()));
        }
        let mut exact_paths: HashMapXxHash3_64<String, ()> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut exact_vec: Vec<Box<str>> = Vec::with_capacity(config.get_exact_paths().len());
        let mut exact_mask: [u64; 4] = [0u64; 4];
        let mut exact_len_mask: u64 = 0;
        let mut exact_min_len: usize = usize::MAX;
        let mut exact_max_len: usize = 0;
        let mut exact_has_root: bool = false;
        for raw_path in config.get_exact_paths() {
            let norm: String = normalize_route_path(raw_path)?;
            if exact_paths.insert(norm.clone(), ()).is_some() {
                return Err(RangeError::DuplicatePath(norm));
            }
            let nb: &[u8] = norm.as_bytes();
            exact_len_mask |= range_len_bit(nb.len());
            if nb.len() > exact_max_len {
                exact_max_len = nb.len();
            }
            if nb.len() < 2 {
                exact_has_root = true;
            } else if nb.len() < exact_min_len {
                exact_min_len = nb.len();
            }
            exact_vec.push(norm.into_boxed_str());
        }
        for ep in &exact_vec {
            let nb: &[u8] = ep.as_bytes();
            if nb.len() >= 2 {
                let b: usize = path_mix_index(nb, exact_min_len);
                exact_mask[b >> 6] |= 1u64 << (b & 63);
            }
        }
        let exact_small: Box<[Box<str>]> = if exact_vec.len() <= SMALL_EXACT_PATHS_LIMIT {
            exact_paths.clear();
            exact_vec.into_boxed_slice()
        } else {
            Box::new([])
        };
        let mut prefix_strings: Vec<String> = Vec::with_capacity(config.get_prefix_paths().len());
        let mut prefix_mask: [u64; 4] = [0u64; 4];
        let mut prefix_min_len: usize = usize::MAX;
        let mut prefix_has_root: bool = false;
        let mut seen_prefixes: HashMapXxHash3_64<String, ()> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        for raw_prefix in config.get_prefix_paths() {
            let norm: String = normalize_route_path(raw_prefix)?;
            if seen_prefixes.insert(norm.clone(), ()).is_some() {
                return Err(RangeError::DuplicatePath(norm));
            }
            let nb: &[u8] = norm.as_bytes();
            if nb.len() < 2 {
                prefix_has_root = true;
            } else if nb.len() < prefix_min_len {
                prefix_min_len = nb.len();
            }
            prefix_strings.push(norm);
        }
        for pfx in &prefix_strings {
            let nb: &[u8] = pfx.as_bytes();
            if nb.len() >= 2 {
                let b: usize = path_mix_index(nb, prefix_min_len);
                prefix_mask[b >> 6] |= 1u64 << (b & 63);
            }
        }
        prefix_strings.sort_by_key(|s: &String| Reverse(s.len()));
        let prefix_vec: Vec<Box<[u8]>> = prefix_strings
            .into_iter()
            .map(|s: String| s.into_bytes().into_boxed_slice())
            .collect();
        let has_prefixes: bool = !prefix_vec.is_empty();
        let has_route_scope: bool =
            !exact_small.is_empty() || !exact_paths.is_empty() || has_prefixes;
        let reject_body: Vec<u8> = config.get_reject_body().as_bytes().to_vec();
        let reject_content_type: String = config.get_reject_content_type().clone();
        let wire_416_full_prefix: Vec<u8> =
            build_frozen_416_prefix(&reject_content_type, reject_body.len());
        let wire_416_head_prefix: Vec<u8> = build_frozen_416_prefix(&reject_content_type, 0);
        let multipart_content_type: String = format!("{MULTIPART_BYTERANGES_PREFIX}{boundary}");
        let telemetry: Box<[RangeTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| RangeTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(RangeEngineInner {
                mode: config.get_mode(),
                has_route_scope,
                exact_small,
                exact_paths,
                exact_mask,
                exact_len_mask,
                exact_min_len,
                exact_max_len,
                exact_has_root,
                prefix_rules: prefix_vec.into_boxed_slice(),
                prefix_mask,
                prefix_min_len,
                prefix_has_root,
                has_prefixes,
                allowed_methods: config.get_allowed_methods(),
                min_body_size: config.get_min_body_size(),
                max_ranges,
                max_header_bytes,
                advertise_accept_ranges: config.get_advertise_accept_ranges(),
                multipart_content_type,
                boundary: boundary.to_owned(),
                wire_416_full_prefix,
                wire_416_head_prefix,
                reject_body,
                reject_content_type,
                telemetry,
            }),
        })
    }

    /// Parses a raw `Range` header value against `total_len` using this engine's configured DoS limits.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `Range` header value.
    /// - `usize` - Total representation length in bytes.
    ///
    /// # Returns
    ///
    /// - `ParsedRangeHeader` - Parsed range evaluation outcome.
    pub fn parse_range(&self, header_value: &str, total_len: usize) -> ParsedRangeHeader {
        let Self { inner } = self;
        parse_range_header(
            header_value.as_bytes(),
            total_len,
            inner.max_ranges,
            inner.max_header_bytes,
        )
    }

    /// Cold helper handling unsatisfiable `416` responses outside the hot single-range stack frame.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    /// - `usize` - Total representation length in bytes.
    /// - `bool` - Whether enforcement mode is enabled.
    ///
    /// # Returns
    ///
    /// - `Result<Status, (usize, bool)>` - `Ok(Status::Continue)` or `Err((total_len, is_head))` for HTTP/1.1 `416`.
    #[cold]
    #[inline(never)]
    fn handle_unsatisfiable_cold(
        &self,
        ctx: &mut Context,
        total_len: usize,
        is_enabled: bool,
    ) -> Result<Status, (usize, bool)> {
        let Self { inner } = self;
        if !is_enabled {
            return Ok(Status::Continue);
        }
        let is_head: bool = ctx.get_request().get_method().is_head();
        if ctx.get_request().get_version().is_http1_1() {
            return Err((total_len, is_head));
        }
        let mut cr_buf: [MaybeUninit<u8>; CONTENT_RANGE_STACK_CAP] =
            [MaybeUninit::uninit(); CONTENT_RANGE_STACK_CAP];
        let cr_val: &str = format_unsatisfiable_range_stack(total_len, &mut cr_buf);
        let resp: &mut Response = ctx.get_mut_response();
        remove_three_response_headers_ci(resp, CONTENT_RANGE, CONTENT_LENGTH, CONTENT_TYPE);
        resp.set_status_code(HttpStatus::RangeNotSatisfiable.code())
            .set_reason_phrase(HttpStatus::phrase(HttpStatus::RangeNotSatisfiable.code()))
            .set_headers_batch(&[
                (CONTENT_TYPE, inner.reject_content_type.as_str()),
                (CONTENT_RANGE, cr_val),
            ]);
        if is_head {
            resp.set_body(Vec::new());
        } else {
            resp.set_body(inner.reject_body.clone());
        }
        Ok(Status::Continue)
    }

    /// Cold helper framing `multipart/byteranges` `206` responses outside the hot single-range stack frame.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    /// - `&[ByteRange]` - Satisfiable multi-range slices.
    /// - `bool` - Whether enforcement mode is enabled.
    ///
    /// # Returns
    ///
    /// - `Result<Status, (usize, bool)>` - Always `Ok(Status::Continue)`.
    #[cold]
    #[inline(never)]
    fn handle_multi_range_cold(
        &self,
        ctx: &mut Context,
        ranges: &[ByteRange],
        is_enabled: bool,
    ) -> Result<Status, (usize, bool)> {
        let Self { inner } = self;
        if !is_enabled {
            return Ok(Status::Continue);
        }
        let part_ct: String = find_response_header_ci(ctx.get_response(), CONTENT_TYPE)
            .map(|val: &str| val.trim().to_owned())
            .unwrap_or_else(|| DEFAULT_PART_CONTENT_TYPE.to_owned());
        let multipart_body: Vec<u8> = build_multipart_byteranges(
            ctx.get_response().get_body(),
            ranges,
            &part_ct,
            &inner.boundary,
        );
        let multipart_len: usize = multipart_body.len();
        let mut cl_buf: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
        let cl_val: &str = format_usize_stack(multipart_len, &mut cl_buf);
        let resp: &mut Response = ctx.get_mut_response();
        remove_three_response_headers_ci(resp, CONTENT_RANGE, CONTENT_LENGTH, CONTENT_TYPE);
        resp.set_status_code(HttpStatus::PartialContent.code())
            .set_reason_phrase(HttpStatus::phrase(HttpStatus::PartialContent.code()))
            .set_headers_batch(&[
                (CONTENT_TYPE, inner.multipart_content_type.as_str()),
                (CONTENT_LENGTH, cl_val),
            ])
            .set_body(multipart_body);
        Ok(Status::Continue)
    }

    /// Internal zero-allocation range evaluation returning `Err((total_len, is_head))` for HTTP/1.1 `416` responses.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Result<Status, (usize, bool)>` - `Ok(Status::Continue)` or `Err((total_len, is_head))` for stack HTTP/1.1 `416` framing.
    pub(crate) fn evaluate_context_fast(&self, ctx: &mut Context) -> Result<Status, (usize, bool)> {
        let Self { inner } = self;
        let stripe: &RangeTelemetryStripe = inner.stripe();
        stripe.requests_total.fetch_add(1, Ordering::Relaxed);
        let req_method_bit: u16 = method_to_bit(ctx.get_request().get_method());
        if (inner.allowed_methods & req_method_bit) == 0 {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return Ok(Status::Continue);
        }
        if !inner.matches_route(ctx.get_request().get_path()) {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return Ok(Status::Continue);
        }
        if ctx.get_response().get_status_code() != HttpStatus::Ok.code() {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return Ok(Status::Continue);
        }
        let total_len: usize = ctx.get_response().get_body().len();
        if total_len < inner.min_body_size {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return Ok(Status::Continue);
        }
        let is_enabled: bool = inner.mode == RangeMode::Enabled;
        if is_enabled
            && inner.advertise_accept_ranges
            && find_response_header_ci(ctx.get_response(), ACCEPT_RANGES).is_none()
        {
            ctx.get_mut_response().set_header(ACCEPT_RANGES, BYTES_UNIT);
        }
        let parsed_range: ParsedRangeFast = {
            let req_hdrs: RangeRequestHeaders<'_> =
                extract_range_request_headers(ctx.get_request());
            let Some(range_val) = req_hdrs.range else {
                stripe.skipped.fetch_add(1, Ordering::Relaxed);
                return Ok(Status::Continue);
            };
            if let Some(if_range_val) = req_hdrs.if_range
                && !evaluate_if_range(if_range_val, ctx.get_response())
            {
                stripe.bypassed_if_range.fetch_add(1, Ordering::Relaxed);
                return Ok(Status::Continue);
            }
            parse_range_header_fast(
                range_val.as_bytes(),
                total_len,
                inner.max_ranges,
                inner.max_header_bytes,
            )
        };
        match parsed_range {
            ParsedRangeFast::Ignore => {
                stripe.skipped.fetch_add(1, Ordering::Relaxed);
                Ok(Status::Continue)
            }
            ParsedRangeFast::Unsatisfiable => {
                stripe.rejected_416.fetch_add(1, Ordering::Relaxed);
                self.handle_unsatisfiable_cold(ctx, total_len, is_enabled)
            }
            ParsedRangeFast::Single(range) => {
                stripe.served_206_single.fetch_add(1, Ordering::Relaxed);
                if !is_enabled {
                    return Ok(Status::Continue);
                }
                let start: usize = range.get_start();
                let end: usize = range.get_end();
                let slice_len: usize = range.len();
                let mut cr_buf: [MaybeUninit<u8>; CONTENT_RANGE_STACK_CAP] =
                    [MaybeUninit::uninit(); CONTENT_RANGE_STACK_CAP];
                let cr_val: &str = format_content_range_stack(start, end, total_len, &mut cr_buf);
                let mut cl_buf: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
                let cl_val: &str = format_usize_stack(slice_len, &mut cl_buf);
                let resp: &mut Response = ctx.get_mut_response();
                let body: &mut Vec<u8> = resp.get_mut_body();
                if start > 0 {
                    body.copy_within(start..=end, 0);
                }
                body.truncate(slice_len);
                resp.set_status_code(HttpStatus::PartialContent.code())
                    .set_reason_phrase(HttpStatus::phrase(HttpStatus::PartialContent.code()));
                set_single_range_headers(resp, cr_val, cl_val);
                Ok(Status::Continue)
            }
            ParsedRangeFast::Multi(ranges) => {
                stripe.served_206_multi.fetch_add(1, Ordering::Relaxed);
                self.handle_multi_range_cold(ctx, &ranges, is_enabled)
            }
        }
    }

    /// Sends an HTTP/1.1 `416 Range Not Satisfiable` wire response using a stack buffer when it fits.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `usize` - Total representation length.
    /// - `bool` - Whether the request method is `HEAD`.
    pub(crate) async fn send_http11_416_stack(
        &self,
        stream: &mut Stream,
        total_len: usize,
        is_head: bool,
    ) {
        let Self { inner } = self;
        let (prefix, body): (&[u8], Option<&[u8]>) = if is_head {
            (&inner.wire_416_head_prefix, None)
        } else {
            (&inner.wire_416_full_prefix, Some(&inner.reject_body))
        };
        let mut stack_buf: [MaybeUninit<u8>; WIRE_416_STACK_CAP] =
            [MaybeUninit::uninit(); WIRE_416_STACK_CAP];
        if let Some(wire) = format_416_wire_stack(prefix, total_len, body, &mut stack_buf) {
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            let _: Result<(), ResponseError> = stream.try_flush().await;
            return;
        }
        let wire: Vec<u8> = build_416_wire_response(prefix, total_len, body);
        let _: Result<(), ResponseError> = stream.try_send(wire).await;
        let _: Result<(), ResponseError> = stream.try_flush().await;
    }

    /// Applies RFC 9110 range processing to `ctx`, mutating `ctx.response` in place for `206` or structured `416`.
    ///
    /// Returns `Ok(Status::Continue)` when response middleware should continue (including `206`,
    /// `If-Range` fallback, skipped responses, `Monitor` mode, or structured H2/H3 `416`), or
    /// `Err(wire_bytes)` when HTTP/1.1 should flush a prebuilt frozen `416` wire response and reject.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Result<Status, Vec<u8>>` - `Ok(Status::Continue)` or `Err(frozen_http11_416_wire)`.
    pub fn evaluate_context(&self, ctx: &mut Context) -> Result<Status, Vec<u8>> {
        let Self { inner } = self;
        match self.evaluate_context_fast(ctx) {
            Ok(status) => Ok(status),
            Err((total_len, is_head)) => {
                let wire: Vec<u8> = if is_head {
                    build_416_wire_response(&inner.wire_416_head_prefix, total_len, None)
                } else {
                    build_416_wire_response(
                        &inner.wire_416_full_prefix,
                        total_len,
                        Some(&inner.reject_body),
                    )
                };
                Err(wire)
            }
        }
    }

    /// Aggregates all 32 cache-line-aligned atomic telemetry stripes into a single snapshot.
    ///
    /// # Returns
    ///
    /// - `RangeMetricsSnapshot` - Aggregated telemetry counters.
    pub fn metrics(&self) -> RangeMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: RangeMetricsSnapshot = RangeMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.requests_total += stripe.requests_total.load(Ordering::Relaxed);
            snap.served_206_single += stripe.served_206_single.load(Ordering::Relaxed);
            snap.served_206_multi += stripe.served_206_multi.load(Ordering::Relaxed);
            snap.rejected_416 += stripe.rejected_416.load(Ordering::Relaxed);
            snap.bypassed_if_range += stripe.bypassed_if_range.load(Ordering::Relaxed);
            snap.skipped += stripe.skipped.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.requests_total.store(0, Ordering::Relaxed);
            stripe.served_206_single.store(0, Ordering::Relaxed);
            stripe.served_206_multi.store(0, Ordering::Relaxed);
            stripe.rejected_416.store(0, Ordering::Relaxed);
            stripe.bypassed_if_range.store(0, Ordering::Relaxed);
            stripe.skipped.store(0, Ordering::Relaxed);
        }
    }
}

/// Inherent implementation of [`RangePlugin`].
impl RangePlugin {
    /// Compiles and installs the global [`RangeEngine`] once before starting the server.
    ///
    /// # Arguments
    ///
    /// - `RangeConfig` - Range plugin configuration.
    ///
    /// # Returns
    ///
    /// - `Result<RangeEngine, RangeError>` - Handle to the installed engine, or validation/already-initialized error.
    pub fn init(config: RangeConfig) -> Result<RangeEngine, RangeError> {
        let engine: RangeEngine = RangeEngine::compile(config)?;
        RANGE_ENGINE
            .set(engine.clone())
            .map_err(|_: RangeEngine| RangeError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Reports whether [`RangePlugin::init`] has installed a global engine.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when initialized.
    #[inline(always)]
    pub fn is_initialized() -> bool {
        RANGE_ENGINE.get().is_some()
    }

    /// Returns a cloned handle to the global [`RangeEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<RangeEngine>` - Global engine handle, or `None`.
    #[inline(always)]
    pub fn engine() -> Option<RangeEngine> {
        RANGE_ENGINE.get().cloned()
    }

    /// Returns aggregated global telemetry, or zeroed defaults when uninitialized.
    ///
    /// # Returns
    ///
    /// - `RangeMetricsSnapshot` - Aggregated global metrics.
    pub fn metrics() -> RangeMetricsSnapshot {
        RANGE_ENGINE
            .get()
            .map_or_else(RangeMetricsSnapshot::default, RangeEngine::metrics)
    }

    /// Resets global telemetry counters when initialized.
    pub fn reset_metrics() {
        if let Some(engine) = RANGE_ENGINE.get() {
            engine.reset_metrics();
        }
    }
}

/// Implements [`ServerHook`] for [`RangeResponseHook`].
impl ServerHook for RangeResponseHook {
    /// Evaluates range slicing synchronously with zero future allocation unless an HTTP/1.1 `416` wire flush is required.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Synchronous continuation, or `None` to flush frozen HTTP/1.1 `416` bytes asynchronously.
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = RANGE_ENGINE.get() else {
            return Some(Status::Continue);
        };
        match engine.evaluate_context_fast(ctx) {
            Ok(status) => Some(status),
            Err((total_len, is_head)) => {
                store_pending_416(ctx, total_len, is_head);
                None
            }
        }
    }

    /// Constructs the response hook, consuming any pending HTTP/1.1 `416` parameters staged by `try_handle_sync`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed response hook.
    async fn new(_stream: &mut Stream, ctx: &mut Context) -> Self {
        if let Some(params) = take_pending_416(ctx) {
            return Self {
                reject_416: Some(params),
            };
        }
        let Some(engine) = RANGE_ENGINE.get() else {
            return Self { reject_416: None };
        };
        match engine.evaluate_context_fast(ctx) {
            Err(params) => Self {
                reject_416: Some(params),
            },
            Ok(_) => Self { reject_416: None },
        }
    }

    /// Writes a prebuilt frozen HTTP/1.1 `416 Range Not Satisfiable` wire response from a stack buffer and rejects further response hooks.
    ///
    /// # Arguments
    ///
    /// - `Self` - Constructed response hook.
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` when `416` wire bytes were emitted, otherwise `Status::Continue`.
    async fn handle(self, stream: &mut Stream, _ctx: &mut Context) -> Status {
        let Self { reject_416 } = self;
        let Some((total_len, is_head)) = reject_416 else {
            return Status::Continue;
        };
        if let Some(engine) = RANGE_ENGINE.get() {
            engine
                .send_http11_416_stack(stream, total_len, is_head)
                .await;
        }
        Status::Reject
    }
}
