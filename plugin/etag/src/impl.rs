use super::*;

/// Default construction for [`EtagConfig`].
impl Default for EtagConfig {
    /// Constructs an [`EtagConfig`] generating strong ETags with `If-Match` validation enabled.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            strength: EtagStrength::Strong,
            min_body_bytes: DEFAULT_MIN_ETAG_BYTES,
            exempt_prefixes: Vec::new(),
            enforce_if_match: true,
        }
    }
}

/// Fluent builder helpers for [`EtagConfig`].
impl EtagConfig {
    /// Selects strong or weak entity-tag generation.
    ///
    /// # Arguments
    ///
    /// - `EtagStrength` - Desired tag strength.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_strength(mut self, strength: EtagStrength) -> Self {
        self.set_strength(strength);
        self
    }

    /// Sets the minimum response body length eligible for automatic ETag computation.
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

    /// Configures path prefixes excluded from ETag processing.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of exempt path prefixes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_exempt_prefixes(prefixes.into_iter().map(Into::into).collect());
        self
    }
}

/// Request precondition and response conditional evaluation methods for [`EtagPlugin`].
impl EtagPlugin {
    /// Computes a 64-bit `XxHash3_64` digest of `body`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Response body bytes.
    ///
    /// # Returns
    ///
    /// - `u64` - 64-bit digest.
    #[inline(always)]
    pub fn hash_entity_bytes(body: &[u8]) -> u64 {
        let mut hasher: XxHash3_64 = XxHash3_64::default();
        hasher.write(body);
        hasher.finish()
    }

    /// Computes a formatted strong or weak ETag string for `body`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Representation bytes.
    /// - `EtagStrength` - Strong or weak tag format.
    ///
    /// # Returns
    ///
    /// - `String` - Formatted HTTP `ETag` header value.
    pub fn compute_etag(body: &[u8], strength: EtagStrength) -> String {
        let digest: u64 = Self::hash_entity_bytes(body);
        match strength {
            EtagStrength::Strong => {
                let buf: [u8; 18] = format_strong_etag_stack(digest);
                unsafe { String::from_utf8_unchecked(buf.to_vec()) }
            }
            EtagStrength::Weak => {
                let buf: [u8; 20] = format_weak_etag_stack(digest);
                unsafe { String::from_utf8_unchecked(buf.to_vec()) }
            }
        }
    }

    /// Evaluates an RFC 9110 §13.1.1 `If-Match` header against `current_etag` using strong comparison.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `If-Match` header value.
    /// - `Option<&str>` - Current entity tag of the target resource (`None` if resource does not exist).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the `If-Match` precondition succeeds.
    pub fn matches_if_match_strong(header_value: &str, current_etag: Option<&str>) -> bool {
        let trimmed: &[u8] = trim_ows(header_value.as_bytes());
        if trimmed == [BYTE_ASTERISK] {
            return current_etag.is_some();
        }
        let Some(current) = current_etag else {
            return false;
        };
        let current_bytes: &[u8] = current.as_bytes();
        if current_bytes.starts_with(WEAK_PREFIX_BYTES) {
            return false;
        }
        if trimmed == current_bytes {
            return true;
        }
        let mut rest: &[u8] = trimmed;
        loop {
            let (token, next): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_COMMA) {
                Some(pos) => (&rest[..pos], &rest[pos + 1..]),
                None => (rest, &[]),
            };
            let cand: &[u8] = trim_ows(token);
            if cand == current_bytes {
                return true;
            }
            if next.is_empty() {
                return false;
            }
            rest = next;
        }
    }

    /// Compiles a standalone [`EtagPlugin`] with an optional [`EtagValidator`].
    ///
    /// # Arguments
    ///
    /// - `EtagConfig` - ETag configuration.
    /// - `Option<Arc<dyn EtagValidator>>` - Optional validator for `If-Match` checks.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled plugin.
    pub fn new(config: EtagConfig, validator: Option<Arc<dyn EtagValidator>>) -> Self {
        let exempt_prefixes: Box<[String]> = config
            .get_exempt_prefixes()
            .iter()
            .filter(|p: &&String| !p.trim().is_empty())
            .map(|p: &String| normalize_prefix(p))
            .collect::<Vec<String>>()
            .into_boxed_slice();
        let (exempt_first_mask, exempt_min_len, has_root_exempt): ([u64; 4], usize, bool) =
            build_exempt_mask(&exempt_prefixes);
        let mut r412: Response = Response::default();
        r412.set_status_code(HttpStatus::PreconditionFailed.code())
            .set_header(CONTENT_TYPE, DEFAULT_PRECONDITION_CONTENT_TYPE)
            .set_body(DEFAULT_PRECONDITION_BODY);
        let precondition_failed_wire: Vec<u8> = r412.build();
        let strength: EtagStrength = config.get_strength();
        let min_body_bytes: usize = config.get_min_body_bytes();
        let enforce_if_match: bool = config.get_enforce_if_match();
        let has_exempt: bool = !exempt_prefixes.is_empty();
        let empty_etag: String = EtagPlugin::compute_etag(&[], strength);
        Self {
            strength,
            min_body_bytes,
            has_exempt,
            has_root_exempt,
            enforce_if_match,
            exempt_first_mask,
            exempt_min_len,
            exempt_prefixes,
            validator,
            empty_etag,
            precondition_failed_wire,
        }
    }

    /// Initializes `slot` once with `config` and an optional [`EtagValidator`].
    ///
    /// # Arguments
    ///
    /// - `&OnceLock<Self>` - Target singleton storage slot.
    /// - `EtagConfig` - ETag configuration.
    /// - `Option<Arc<dyn EtagValidator>>` - Optional optimistic concurrency validator.
    ///
    /// # Returns
    ///
    /// - `&Self` - Reference to the initialized plugin.
    pub(crate) fn init_in(
        slot: &OnceLock<Self>,
        config: EtagConfig,
        validator: Option<Arc<dyn EtagValidator>>,
    ) -> &Self {
        slot.get_or_init(|| Self::new(config, validator))
    }

    /// Initializes the global [`EtagPlugin`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `EtagConfig` - ETag configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the global plugin.
    pub fn init(config: EtagConfig) -> &'static Self {
        Self::init_in(&ETAG_PLUGIN, config, None)
    }

    /// Initializes the global [`EtagPlugin`] singleton with a custom [`EtagValidator`].
    ///
    /// # Arguments
    ///
    /// - `EtagConfig` - ETag configuration.
    /// - `Arc<dyn EtagValidator>` - Optimistic concurrency validator.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the global plugin.
    pub fn init_with_validator(
        config: EtagConfig,
        validator: Arc<dyn EtagValidator>,
    ) -> &'static Self {
        Self::init_in(&ETAG_PLUGIN, config, Some(validator))
    }

    /// Returns the initialized global [`EtagPlugin`], if configured.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        ETAG_PLUGIN.get()
    }

    /// Evaluates `If-Match` precondition on a mutating request; returns `false` when `412` must be sent.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when precondition passes or does not apply; `false` when violated.
    #[inline(always)]
    pub fn check_if_match(&self, request: &Request) -> bool {
        let Self {
            enforce_if_match,
            validator,
            ..
        } = self;
        if !*enforce_if_match {
            return true;
        }
        let Some(val_impl) = validator else {
            return true;
        };
        let method: &Method = request.get_method();
        if method.is_get() || method.is_head() || method.is_options() {
            return true;
        }
        if request.get_headers().is_empty() {
            return true;
        }
        self.check_if_match_slow(request, val_impl.as_ref())
    }

    /// Evaluates `If-Match` header presence, exempt prefixes, and validator comparison off the hot path.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming mutating HTTP request with non-empty headers.
    /// - `&dyn EtagValidator` - Configured optimistic concurrency validator.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when precondition passes or is exempt; `false` when violated.
    #[cold]
    #[inline(never)]
    fn check_if_match_slow(&self, request: &Request, val_impl: &dyn EtagValidator) -> bool {
        let Self {
            exempt_prefixes,
            exempt_first_mask,
            exempt_min_len,
            has_root_exempt,
            ..
        } = self;
        let Some(if_match_val) = find_req_header_vals(request.get_headers(), IF_MATCH)
            .and_then(|vals: &VecDeque<String>| vals.back())
        else {
            return true;
        };
        if !exempt_prefixes.is_empty()
            && exempt_mask_may_match(
                request.get_path(),
                exempt_first_mask,
                *exempt_min_len,
                *has_root_exempt,
            )
            && exempt_prefixes
                .iter()
                .any(|p: &String| path_matches_prefix(request.get_path(), p))
        {
            return true;
        }
        let current: Option<String> = val_impl.current_etag(request);
        EtagPlugin::matches_if_match_strong(if_match_val, current.as_deref())
    }

    /// Generates an ETag if absent and converts matching `If-None-Match` GET/HEAD responses to `304`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the response was converted to `304 Not Modified`.
    #[inline]
    pub fn apply_response(&self, ctx: &mut Context) -> bool {
        let Self {
            strength,
            min_body_bytes,
            has_exempt,
            exempt_prefixes,
            exempt_first_mask,
            exempt_min_len,
            has_root_exempt,
            empty_etag,
            ..
        } = self;
        let request: &Request = ctx.get_request();
        let method: &Method = request.get_method();
        if !method.is_get() && !method.is_head() {
            return false;
        }
        if *has_exempt
            && exempt_mask_may_match(
                request.get_path(),
                exempt_first_mask,
                *exempt_min_len,
                *has_root_exempt,
            )
            && exempt_prefixes
                .iter()
                .any(|p: &String| path_matches_prefix(request.get_path(), p))
        {
            return false;
        }
        let response: &Response = ctx.get_response();
        let status: usize = response.get_status_code();
        if !(200..300).contains(&status) || status_has_no_body(status) {
            return false;
        }
        let has_req_headers: bool = !request.get_headers().is_empty();
        let existing_tag: Option<&str> = find_resp_header_back(response.get_headers(), ETAG);
        let matched: bool = if let Some(tag) = existing_tag {
            has_req_headers && matches_if_none_match_fast(request, tag)
        } else {
            let body: &[u8] = response.get_body();
            if body.len() < *min_body_bytes {
                return false;
            }
            if body.is_empty() {
                let tag: &str = empty_etag.as_str();
                let opaque: &[u8] = if tag.as_bytes().starts_with(WEAK_PREFIX_BYTES) {
                    &tag.as_bytes()[2..]
                } else {
                    tag.as_bytes()
                };
                let is_match: bool =
                    has_req_headers && matches_if_none_match_opaque(request, opaque);
                upsert_etag_header_fast(ctx.get_mut_response(), tag);
                is_match
            } else {
                let digest: u64 = EtagPlugin::hash_entity_bytes(body);
                match *strength {
                    EtagStrength::Strong => {
                        let buf: [u8; 18] = format_strong_etag_stack(digest);
                        let tag: &str = unsafe { from_utf8_unchecked(&buf) };
                        let is_match: bool =
                            has_req_headers && matches_if_none_match_opaque(request, &buf);
                        upsert_etag_header_fast(ctx.get_mut_response(), tag);
                        is_match
                    }
                    EtagStrength::Weak => {
                        let buf: [u8; 20] = format_weak_etag_stack(digest);
                        let tag: &str = unsafe { from_utf8_unchecked(&buf) };
                        let is_match: bool =
                            has_req_headers && matches_if_none_match_opaque(request, &buf[2..]);
                        upsert_etag_header_fast(ctx.get_mut_response(), tag);
                        is_match
                    }
                }
            }
        };
        if matched {
            let resp: &mut Response = ctx.get_mut_response();
            resp.set_status_code(HttpStatus::NotModified.code());
            resp.get_mut_body().clear();
            return true;
        }
        false
    }
}

/// Implements [`ServerHook`] for [`EtagRequestHook`].
impl ServerHook for EtagRequestHook {
    /// Constructs a per-request [`EtagRequestHook`].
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

    /// Synchronously evaluates `If-Match` preconditions and only falls back to async when sending `412`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when bypassed or satisfied, or `None` to send `412`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = EtagPlugin::get() else {
            return Some(Status::Continue);
        };
        if plugin.check_if_match(ctx.get_request()) {
            return Some(Status::Continue);
        }
        stash_if_match_reject(ctx);
        None
    }

    /// Enforces `If-Match` preconditions on mutating requests when an [`EtagValidator`] is configured.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when satisfied; `Status::Reject` after sending `412`.
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = EtagPlugin::get() else {
            return Status::Continue;
        };
        let stashed_reject: bool = take_if_match_reject(ctx);
        let rejected: bool = if stashed_reject {
            true
        } else {
            !plugin.check_if_match(ctx.get_request())
        };
        if rejected {
            let EtagPlugin {
                precondition_failed_wire,
                ..
            } = plugin;
            let _: Result<(), ResponseError> = stream.try_send(precondition_failed_wire).await;
            return Status::Reject;
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`EtagResponseHook`].
impl ServerHook for EtagResponseHook {
    /// Constructs a per-response [`EtagResponseHook`].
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

    /// Synchronously generates `ETag` headers and converts matching `If-None-Match` responses to `304 Not Modified`.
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
        let Some(plugin) = EtagPlugin::get() else {
            return Some(Status::Continue);
        };
        let _: bool = plugin.apply_response(ctx);
        Some(Status::Continue)
    }

    /// Generates `ETag` headers and converts matching `If-None-Match` responses to `304 Not Modified`.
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
