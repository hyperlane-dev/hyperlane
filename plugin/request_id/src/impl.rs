use super::*;

/// Implements [`Default`] for [`RequestIdStrategy`] selecting RFC 9562 [`RequestIdStrategy::UuidV7`].
impl Default for RequestIdStrategy {
    /// Returns [`RequestIdStrategy::UuidV7`].
    ///
    /// # Returns
    ///
    /// - `Self` - Default UUIDv7 generation strategy.
    fn default() -> Self {
        Self::UuidV7
    }
}

/// Implements [`Debug`] for [`RequestIdStrategy`] including opaque custom generator closures.
impl Debug for RequestIdStrategy {
    /// Formats the generation strategy for diagnostics.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UuidV7 => f.write_str(DEBUG_UUID_V7),
            Self::Ulid => f.write_str(DEBUG_ULID),
            Self::PrefixedBase62 { prefix, random_len } => f
                .debug_struct(DEBUG_PREFIXED_BASE62)
                .field(DEBUG_FIELD_PREFIX, prefix)
                .field(DEBUG_FIELD_RANDOM_LEN, random_len)
                .finish(),
            Self::PrefixedHex { prefix, random_len } => f
                .debug_struct(DEBUG_PREFIXED_HEX)
                .field(DEBUG_FIELD_PREFIX, prefix)
                .field(DEBUG_FIELD_RANDOM_LEN, random_len)
                .finish(),
            Self::Custom(_) => f.write_str(DEBUG_CUSTOM_GENERATOR),
        }
    }
}

/// Implements [`Display`] for [`RequestIdError`].
impl Display for RequestIdError {
    /// Formats a human-readable configuration or initialization error message.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHeaderName(name) => {
                f.write_str(ERR_INVALID_HEADER_NAME_PREFIX)?;
                f.write_str(name)
            }
            Self::InvalidAttributeKey => f.write_str(ERR_INVALID_ATTR_KEY),
            Self::InvalidLengthBounds => f.write_str(ERR_INVALID_LENGTH_BOUNDS),
            Self::InvalidStrategy => f.write_str(ERR_INVALID_STRATEGY),
            Self::InvalidPath(path) => {
                f.write_str(ERR_INVALID_PATH_PREFIX)?;
                f.write_str(path)
            }
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`RequestIdError`].
impl Error for RequestIdError {}

/// Inherent PRNG helpers for [`RequestIdRngState`].
impl RequestIdRngState {
    /// Seeds a thread-unique `xoroshiro128++` state from wall-clock nanoseconds, PID, stack ASLR, and an atomic counter.
    ///
    /// # Returns
    ///
    /// - `Self` - Non-zero seeded per-thread PRNG state.
    pub(crate) fn seeded() -> Self {
        let nanos: u128 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq: u64 = RNG_SEED_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid: u64 = process::id() as u64;
        let stack_addr: u64 = (&nanos as *const u128) as usize as u64;
        let base: u64 = (nanos as u64)
            ^ ((nanos >> 64) as u64).rotate_left(19)
            ^ pid.rotate_left(31)
            ^ stack_addr.rotate_left(7)
            ^ seq.wrapping_mul(SPLITMIX_GAMMA);
        let s0: u64 = splitmix64(base);
        let s1: u64 = splitmix64(s0).max(1);
        Self {
            s0,
            s1,
            uuid_last_ms: 0,
            uuid_seq: 0,
            ulid_last_ms: 0,
            ulid_rand_hi: 0,
            ulid_rand_lo: 0,
        }
    }

    /// Advances the `xoroshiro128++` generator and returns the next 64-bit pseudo-random word.
    ///
    /// # Returns
    ///
    /// - `u64` - High-quality 64-bit random value.
    #[inline(always)]
    pub(crate) fn next_u64(&mut self) -> u64 {
        let Self { s0, s1, .. } = self;
        let a: u64 = *s0;
        let mut b: u64 = *s1;
        let result: u64 = a.wrapping_add(b).rotate_left(17).wrapping_add(a);
        b ^= a;
        *s0 = a.rotate_left(49) ^ b ^ (b << 21);
        *s1 = b.rotate_left(28);
        result
    }
}

/// Implements [`Default`] for [`RequestIdConfig`].
impl Default for RequestIdConfig {
    /// Returns a production-ready default configuration using UUIDv7, `TrustValidOrGenerate`, `X-Request-Id`, and `"request_id"`.
    ///
    /// # Returns
    ///
    /// - `Self` - Default [`RequestIdConfig`].
    fn default() -> Self {
        Self {
            mode: RequestIdMode::Enforce,
            strategy: RequestIdStrategy::UuidV7,
            trust_policy: RequestIdTrustPolicy::TrustValidOrGenerate,
            header_name: DEFAULT_REQUEST_ID_HEADER.to_owned(),
            fallback_headers: Vec::new(),
            response_header_name: DEFAULT_RESPONSE_ID_HEADER.to_owned(),
            echo_response_header: true,
            normalize_request_header: true,
            attribute_key: DEFAULT_REQUEST_ID_ATTR_KEY.to_owned(),
            min_length: DEFAULT_MIN_ID_LENGTH,
            max_length: DEFAULT_MAX_ID_LENGTH,
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            excluded_methods: Vec::new(),
            rejected_body: DEFAULT_REJECTED_BODY.to_owned(),
        }
    }
}

/// Fluent builder helpers for [`RequestIdConfig`].
impl RequestIdConfig {
    /// Sets the operating mode (`Enforce` or `Monitor`).
    ///
    /// # Arguments
    ///
    /// - `RequestIdMode` - Operating mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_mode(mut self, mode: RequestIdMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Sets the request ID generation strategy.
    ///
    /// # Arguments
    ///
    /// - `RequestIdStrategy` - Generation strategy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_strategy(mut self, strategy: RequestIdStrategy) -> Self {
        self.set_strategy(strategy);
        self
    }

    /// Sets the incoming request header trust and sanitization policy.
    ///
    /// # Arguments
    ///
    /// - `RequestIdTrustPolicy` - Trust policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_trust_policy(mut self, policy: RequestIdTrustPolicy) -> Self {
        self.set_trust_policy(policy);
        self
    }

    /// Sets the primary incoming request header name.
    ///
    /// # Arguments
    ///
    /// - `S` - Header name (normalized case-insensitively during compilation).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_header_name<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.set_header_name(header.into());
        self
    }

    /// Sets ordered fallback incoming alias header names (for example `["x-correlation-id", "request-id"]`).
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of alias header names.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_fallback_headers<I, S>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let list: Vec<String> = headers.into_iter().map(Into::into).collect();
        self.set_fallback_headers(list);
        self
    }

    /// Sets the outgoing response header name echoed on responses.
    ///
    /// # Arguments
    ///
    /// - `S` - Response header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_response_header_name<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.set_response_header_name(header.into());
        self
    }

    /// Configures whether the active request ID is echoed on outgoing responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to emit the configured response header.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_echo_response_header(mut self, enabled: bool) -> Self {
        self.set_echo_response_header(enabled);
        self
    }

    /// Configures whether the active request ID is written back into the incoming request header.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to normalize the request header in place.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_normalize_request_header(mut self, enabled: bool) -> Self {
        self.set_normalize_request_header(enabled);
        self
    }

    /// Sets the [`Context`] attribute key storing the active request ID string.
    ///
    /// # Arguments
    ///
    /// - `S` - Attribute key name (default `"request_id"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_attribute_key<S>(mut self, key: S) -> Self
    where
        S: Into<String>,
    {
        self.set_attribute_key(key.into());
        self
    }

    /// Sets inclusive minimum and maximum accepted byte lengths for incoming request IDs.
    ///
    /// # Arguments
    ///
    /// - `usize` - Inclusive minimum length (`>= 1`).
    /// - `usize` - Inclusive maximum length (`>= min_length` and `<= 1024`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_length_bounds(mut self, min_length: usize, max_length: usize) -> Self {
        self.set_min_length(min_length);
        self.set_max_length(max_length);
        self
    }

    /// Sets exact request paths excluded from request ID processing.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of exact paths starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let list: Vec<String> = paths.into_iter().map(Into::into).collect();
        self.set_excluded_paths(list);
        self
    }

    /// Sets segment-bounded request path prefixes excluded from request ID processing.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of path prefixes starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let list: Vec<String> = prefixes.into_iter().map(Into::into).collect();
        self.set_excluded_prefixes(list);
        self
    }

    /// Sets HTTP methods excluded from request ID processing.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of excluded HTTP methods.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_methods<I>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = Method>,
    {
        let list: Vec<Method> = methods.into_iter().collect();
        self.set_excluded_methods(list);
        self
    }

    /// Sets the plain-text response body emitted on `400 Bad Request` rejections.
    ///
    /// # Arguments
    ///
    /// - `S` - Plain-text rejection body.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_rejected_body<S>(mut self, body: S) -> Self
    where
        S: Into<String>,
    {
        self.set_rejected_body(body.into());
        self
    }
}

/// Internal runtime helpers for [`RequestIdEngineInner`].
impl RequestIdEngineInner {
    /// Reports whether `req` matches any configured path, prefix, or method exclusion.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when request ID processing should be skipped.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn is_excluded(&self, req: &Request) -> bool {
        let Self {
            has_exclusions,
            excluded_methods_mask,
            excluded_paths_small,
            excluded_paths_set,
            excluded_prefixes,
            excluded_first_mask,
            has_root_excluded,
            ..
        } = self;
        if !*has_exclusions {
            return false;
        }
        if (*excluded_methods_mask & method_to_bit(req.get_method())) != 0 {
            return true;
        }
        let path: &str = req.get_path();
        if !excluded_mask_may_match(path, excluded_first_mask, *has_root_excluded) {
            return false;
        }
        if let Some(set) = excluded_paths_set {
            if set.contains(path) {
                return true;
            }
        } else if excluded_paths_small
            .iter()
            .any(|excluded: &String| excluded == path)
        {
            return true;
        }
        excluded_prefixes
            .iter()
            .any(|prefix: &String| prefix_matches_segment(path, prefix))
    }

    /// Inspects primary and fallback request headers for a caller-supplied request ID.
    ///
    /// # Arguments
    ///
    /// - `&'a Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `Option<(&'a str, bool)>` - `Some((raw_value, from_primary))` if any configured header is present.
    #[inline(always)]
    pub(crate) fn find_incoming_header<'a>(&self, req: &'a Request) -> Option<(&'a str, bool)> {
        let Self {
            header_name_lower,
            fallback_headers_lower,
            ..
        } = self;
        let headers: &'a RequestHeaders = req.get_headers();
        if let Some(val) = request_header_back(headers, header_name_lower) {
            return Some((val, true));
        }
        for alias in fallback_headers_lower.iter() {
            if let Some(val) = request_header_back(headers, alias) {
                return Some((val, false));
            }
        }
        None
    }

    /// Returns the active request ID previously stored in `ctx`, if any.
    ///
    /// # Arguments
    ///
    /// - `&'a Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<&'a str>` - Borrowed request ID string stored under `attribute_map_key`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn get_request_id_ref<'a>(&self, ctx: &'a Context) -> Option<&'a str> {
        let Self {
            attribute_map_key, ..
        } = self;
        find_attr_ref(ctx.get_attributes(), attribute_map_key)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<String>())
            .map(String::as_str)
    }

    /// Synchronously executes the request phase (validation, generation, context propagation, header normalization).
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` for all normal/monitor/skipped requests, or `None` when `400 Bad Request` must be sent.
    #[inline]
    pub(crate) fn handle_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Self {
            mode,
            strategy,
            trust_policy,
            header_name_lower,
            normalize_request_header,
            attribute_map_key,
            min_length,
            max_length,
            telemetry,
            ..
        } = self;
        let stripe: &RequestIdTelemetryStripe = &telemetry[current_telemetry_stripe()];
        if self.is_excluded(ctx.get_request()) {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            store_decision(ctx, RequestIdDecision::Skipped);
            return Some(Status::Continue);
        }
        let mut stack_id: [MaybeUninit<u8>; STACK_ID_BUF_LEN] =
            [MaybeUninit::uninit(); STACK_ID_BUF_LEN];
        let mut stack_len: usize = 0;
        let mut heap_id: Option<String> = None;
        let decision: RequestIdDecision;
        let needs_req_header_write: bool;
        match *trust_policy {
            RequestIdTrustPolicy::AlwaysGenerate => {
                stripe.generated.fetch_add(1, Ordering::Relaxed);
                let (slen, owned): (usize, Option<String>) =
                    generate_request_id_into(strategy, &mut stack_id);
                stack_len = slen;
                heap_id = owned;
                decision = RequestIdDecision::Generated;
                needs_req_header_write = *normalize_request_header;
            }
            RequestIdTrustPolicy::TrustValidOrGenerate => {
                match self.find_incoming_header(ctx.get_request()) {
                    Some((raw, from_primary)) => {
                        if is_valid_request_id(raw, *min_length, *max_length) {
                            stripe.propagated.fetch_add(1, Ordering::Relaxed);
                            let raw_bytes: &[u8] = raw.as_bytes();
                            if raw_bytes.len() <= STACK_ID_BUF_LEN {
                                unsafe {
                                    copy_nonoverlapping(
                                        raw_bytes.as_ptr(),
                                        stack_id.as_mut_ptr().cast::<u8>(),
                                        raw_bytes.len(),
                                    );
                                }
                                stack_len = raw_bytes.len();
                            } else {
                                heap_id = Some(raw.to_owned());
                            }
                            decision = RequestIdDecision::Propagated;
                            needs_req_header_write = *normalize_request_header && !from_primary;
                        } else {
                            stripe.invalid_replaced.fetch_add(1, Ordering::Relaxed);
                            let (slen, owned): (usize, Option<String>) =
                                generate_request_id_into(strategy, &mut stack_id);
                            stack_len = slen;
                            heap_id = owned;
                            decision = RequestIdDecision::InvalidReplaced;
                            needs_req_header_write = *normalize_request_header;
                        }
                    }
                    None => {
                        stripe.generated.fetch_add(1, Ordering::Relaxed);
                        let (slen, owned): (usize, Option<String>) =
                            generate_request_id_into(strategy, &mut stack_id);
                        stack_len = slen;
                        heap_id = owned;
                        decision = RequestIdDecision::Generated;
                        needs_req_header_write = *normalize_request_header;
                    }
                }
            }
            RequestIdTrustPolicy::TrustValidOrReject400 => {
                match self.find_incoming_header(ctx.get_request()) {
                    Some((raw, from_primary)) => {
                        if is_valid_request_id(raw, *min_length, *max_length) {
                            stripe.propagated.fetch_add(1, Ordering::Relaxed);
                            let raw_bytes: &[u8] = raw.as_bytes();
                            if raw_bytes.len() <= STACK_ID_BUF_LEN {
                                unsafe {
                                    copy_nonoverlapping(
                                        raw_bytes.as_ptr(),
                                        stack_id.as_mut_ptr().cast::<u8>(),
                                        raw_bytes.len(),
                                    );
                                }
                                stack_len = raw_bytes.len();
                            } else {
                                heap_id = Some(raw.to_owned());
                            }
                            decision = RequestIdDecision::Propagated;
                            needs_req_header_write = *normalize_request_header && !from_primary;
                        } else {
                            stripe.invalid_rejected.fetch_add(1, Ordering::Relaxed);
                            store_decision(ctx, RequestIdDecision::InvalidRejected);
                            if *mode == RequestIdMode::Enforce {
                                stash_pending_reject(ctx);
                                return None;
                            }
                            let (slen, owned): (usize, Option<String>) =
                                generate_request_id_into(strategy, &mut stack_id);
                            stack_len = slen;
                            heap_id = owned;
                            decision = RequestIdDecision::InvalidRejected;
                            needs_req_header_write = *normalize_request_header;
                        }
                    }
                    None => {
                        stripe.generated.fetch_add(1, Ordering::Relaxed);
                        let (slen, owned): (usize, Option<String>) =
                            generate_request_id_into(strategy, &mut stack_id);
                        stack_len = slen;
                        heap_id = owned;
                        decision = RequestIdDecision::Generated;
                        needs_req_header_write = *normalize_request_header;
                    }
                }
            }
        }
        let active_str: &str = if let Some(ref owned) = heap_id {
            owned.as_str()
        } else {
            unsafe {
                from_utf8_unchecked(from_raw_parts(stack_id.as_ptr().cast::<u8>(), stack_len))
            }
        };
        if needs_req_header_write {
            set_req_header_reuse(
                ctx.get_mut_request().get_mut_headers(),
                header_name_lower,
                active_str,
            );
        }
        set_attr_string_reuse(ctx, attribute_map_key, active_str);
        store_decision(ctx, decision);
        Some(Status::Continue)
    }

    /// Synchronously echoes the active request ID header onto the outgoing response when configured.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request and response context.
    #[inline]
    pub(crate) fn handle_response_sync(&self, ctx: &mut Context) {
        let Self {
            echo_response_header,
            response_header_lower,
            telemetry,
            ..
        } = self;
        if !*echo_response_header {
            return;
        }
        let mut stack_buf: [MaybeUninit<u8>; STACK_ID_BUF_LEN] =
            [MaybeUninit::uninit(); STACK_ID_BUF_LEN];
        let mut stack_len: usize = 0;
        let mut heap_id: Option<String> = None;
        match self.get_request_id_ref(ctx) {
            Some(id_ref) => {
                let bytes: &[u8] = id_ref.as_bytes();
                if bytes.len() <= STACK_ID_BUF_LEN {
                    unsafe {
                        copy_nonoverlapping(
                            bytes.as_ptr(),
                            stack_buf.as_mut_ptr().cast::<u8>(),
                            bytes.len(),
                        );
                    }
                    stack_len = bytes.len();
                } else {
                    heap_id = Some(id_ref.to_owned());
                }
            }
            None => return,
        }
        if let Some(owned) = heap_id {
            set_resp_header_reuse(
                ctx.get_mut_response().get_mut_headers(),
                response_header_lower,
                owned.as_str(),
            );
        } else {
            let id_str: &str = unsafe {
                from_utf8_unchecked(from_raw_parts(stack_buf.as_ptr().cast::<u8>(), stack_len))
            };
            set_resp_header_reuse(
                ctx.get_mut_response().get_mut_headers(),
                response_header_lower,
                id_str,
            );
        }
        telemetry[current_telemetry_stripe()]
            .echoed
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Sends the `400 Bad Request` rejection response using frozen HTTP/1.1 wire bytes or framed HTTP/2/HTTP/3 fallback.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    pub(crate) async fn send_reject_400(&self, stream: &mut Stream, ctx: &mut Context) {
        let Self {
            rejected_body,
            wire_400,
            wire_400_head,
            ..
        } = self;
        if ctx.get_request().get_version().is_http1_1() {
            let wire: &[u8] = if ctx.get_request().get_method().is_head() {
                wire_400_head
            } else {
                wire_400
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        ctx.get_mut_response()
            .set_status_code(HttpStatus::BadRequest.code())
            .set_header(CONTENT_TYPE, REJECTED_CONTENT_TYPE)
            .set_body(rejected_body.as_ref());
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }
}

/// Compilation, generation, validation, and telemetry APIs for [`RequestIdEngine`].
impl RequestIdEngine {
    /// Compiles and validates `config` into an immutable zero-allocation [`RequestIdEngine`].
    ///
    /// # Arguments
    ///
    /// - `RequestIdConfig` - Configuration to validate and compile.
    ///
    /// # Returns
    ///
    /// - `Result<Self, RequestIdError>` - Compiled engine or validation error.
    pub fn try_new(config: RequestIdConfig) -> Result<Self, RequestIdError> {
        let header_name_lower: String = normalize_header_name(config.get_header_name())?;
        let response_header_lower: String =
            normalize_header_name(config.get_response_header_name())?;
        let mut fallback_headers: Vec<String> =
            Vec::with_capacity(config.get_fallback_headers().len());
        for alias in config.get_fallback_headers() {
            let lower: String = normalize_header_name(alias)?;
            if lower != header_name_lower && !fallback_headers.contains(&lower) {
                fallback_headers.push(lower);
            }
        }
        let attr_key: &str = config.get_attribute_key().trim();
        if attr_key.is_empty()
            || attr_key
                .as_bytes()
                .iter()
                .any(|b: &u8| *b < BYTE_SPACE || *b == BYTE_DEL || *b == b'"' || *b == b'\\')
        {
            return Err(RequestIdError::InvalidAttributeKey);
        }
        let min_length: usize = config.get_min_length();
        let max_length: usize = config.get_max_length();
        let too_short_or_inverted: bool = min_length == 0 || min_length > max_length;
        if too_short_or_inverted || max_length > MAX_ALLOWED_ID_LENGTH {
            return Err(RequestIdError::InvalidLengthBounds);
        }
        match config.get_strategy() {
            RequestIdStrategy::PrefixedBase62 { prefix, random_len }
            | RequestIdStrategy::PrefixedHex { prefix, random_len } => {
                if *random_len == 0
                    || !is_valid_request_id_bytes(prefix.as_bytes())
                    || prefix.len().saturating_add(*random_len) > max_length
                {
                    return Err(RequestIdError::InvalidStrategy);
                }
            }
            RequestIdStrategy::UuidV7 | RequestIdStrategy::Ulid | RequestIdStrategy::Custom(_) => {}
        }
        let mut excluded_methods_mask: u16 = 0;
        for method in config.get_excluded_methods() {
            excluded_methods_mask |= method_to_bit(method);
        }
        let mut excluded_paths: Vec<String> = Vec::with_capacity(config.get_excluded_paths().len());
        for path in config.get_excluded_paths() {
            excluded_paths.push(normalize_path(path)?);
        }
        let mut excluded_prefixes: Vec<String> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        for prefix in config.get_excluded_prefixes() {
            excluded_prefixes.push(normalize_path(prefix)?);
        }
        let (excluded_first_mask, has_root_excluded): ([u64; 4], bool) =
            build_excluded_first_mask(&excluded_paths, &excluded_prefixes);
        let (excluded_paths_small, excluded_paths_set): (
            Box<[String]>,
            Option<HashSetXxHash3_64<String>>,
        ) = if excluded_paths.len() > EXCLUDE_HASH_THRESHOLD {
            let mut set: HashSetXxHash3_64<String> =
                HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
            for p in excluded_paths {
                let _: bool = set.insert(p);
            }
            (Box::new([]), Some(set))
        } else {
            (excluded_paths.into_boxed_slice(), None)
        };
        let has_exclusions: bool = excluded_methods_mask != 0
            || !excluded_paths_small.is_empty()
            || excluded_paths_set.is_some()
            || !excluded_prefixes.is_empty();
        let attribute_map_key: String = format_external_map_key(attr_key);
        let rejected_body: Box<[u8]> = config
            .get_rejected_body()
            .as_bytes()
            .to_vec()
            .into_boxed_slice();
        let (wire_400, wire_400_head): (Box<[u8]>, Box<[u8]>) = build_400_wires(&rejected_body);
        let telemetry: Box<[RequestIdTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| RequestIdTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(RequestIdEngineInner {
                mode: config.get_mode(),
                strategy: config.get_strategy().clone(),
                trust_policy: config.get_trust_policy(),
                header_name_lower,
                fallback_headers_lower: fallback_headers.into_boxed_slice(),
                response_header_lower,
                echo_response_header: config.get_echo_response_header(),
                normalize_request_header: config.get_normalize_request_header(),
                attribute_map_key,
                min_length,
                max_length,
                excluded_methods_mask,
                excluded_paths_small,
                excluded_paths_set,
                excluded_prefixes: excluded_prefixes.into_boxed_slice(),
                excluded_first_mask,
                has_root_excluded,
                has_exclusions,
                rejected_body,
                wire_400,
                wire_400_head,
                telemetry,
            }),
        })
    }

    /// Generates one fresh request ID using this engine's configured strategy.
    ///
    /// # Returns
    ///
    /// - `String` - Newly generated request ID.
    #[inline]
    pub fn generate(&self) -> String {
        let Self { inner } = self;
        generate_request_id(&inner.strategy)
    }

    /// Validates whether `candidate` satisfies this engine's length bounds and strict ASCII character policy.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate request ID string.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `candidate` is accepted.
    #[inline(always)]
    pub fn validate(&self, candidate: &str) -> bool {
        let Self { inner } = self;
        is_valid_request_id(candidate, inner.min_length, inner.max_length)
    }

    /// Returns the active request ID stored inside `ctx` for this engine's configured attribute key.
    ///
    /// # Arguments
    ///
    /// - `&'a Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<&'a str>` - Borrowed request ID string, if present.
    #[inline(always)]
    pub fn get_request_id<'a>(&self, ctx: &'a Context) -> Option<&'a str> {
        let Self { inner } = self;
        inner.get_request_id_ref(ctx)
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 cache-line-aligned atomic stripes.
    ///
    /// # Returns
    ///
    /// - `RequestIdMetricsSnapshot` - Cumulative request ID telemetry counters.
    #[inline]
    pub fn snapshot(&self) -> RequestIdMetricsSnapshot {
        let Self { inner } = self;
        let mut generated: u64 = 0;
        let mut propagated: u64 = 0;
        let mut invalid_replaced: u64 = 0;
        let mut invalid_rejected: u64 = 0;
        let mut echoed: u64 = 0;
        let mut skipped: u64 = 0;
        for stripe in inner.telemetry.iter() {
            generated = generated.wrapping_add(stripe.generated.load(Ordering::Relaxed));
            propagated = propagated.wrapping_add(stripe.propagated.load(Ordering::Relaxed));
            invalid_replaced =
                invalid_replaced.wrapping_add(stripe.invalid_replaced.load(Ordering::Relaxed));
            invalid_rejected =
                invalid_rejected.wrapping_add(stripe.invalid_rejected.load(Ordering::Relaxed));
            echoed = echoed.wrapping_add(stripe.echoed.load(Ordering::Relaxed));
            skipped = skipped.wrapping_add(stripe.skipped.load(Ordering::Relaxed));
        }
        RequestIdMetricsSnapshot {
            generated,
            propagated,
            invalid_replaced,
            invalid_rejected,
            echoed,
            skipped,
        }
    }

    /// Synchronously runs the request phase of this engine against `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` or `None` when a `400 Bad Request` response is required.
    #[inline(always)]
    pub fn handle_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Self { inner } = self;
        inner.handle_request_sync(ctx)
    }

    /// Synchronously runs the response echo phase of this engine against `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request and response context.
    #[inline(always)]
    pub fn handle_response_sync(&self, ctx: &mut Context) {
        let Self { inner } = self;
        inner.handle_response_sync(ctx);
    }

    /// Flushes a `400 Bad Request` rejection response over `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    #[inline]
    pub async fn send_reject_400(&self, stream: &mut Stream, ctx: &mut Context) {
        let Self { inner } = self;
        inner.send_reject_400(stream, ctx).await;
    }
}

/// Process-wide singleton management, context access, and telemetry APIs for [`RequestIdPlugin`].
impl RequestIdPlugin {
    /// Compiles `config` and initializes the process-wide [`RequestIdPlugin`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `RequestIdConfig` - Request ID configuration to validate and install.
    ///
    /// # Returns
    ///
    /// - `Result<&'static RequestIdEngine, RequestIdError>` - Reference to the installed global engine or validation/re-init error.
    pub fn init(config: RequestIdConfig) -> Result<&'static RequestIdEngine, RequestIdError> {
        let engine: RequestIdEngine = RequestIdEngine::try_new(config)?;
        let mut initialized_here: bool = false;
        let installed: &'static RequestIdEngine = GLOBAL_REQUEST_ID_ENGINE.get_or_init(|| {
            initialized_here = true;
            engine
        });
        if !initialized_here {
            return Err(RequestIdError::AlreadyInitialized);
        }
        Ok(installed)
    }

    /// Returns the active global [`RequestIdEngine`], or `None` if [`RequestIdPlugin::init`] has not been called.
    ///
    /// # Returns
    ///
    /// - `Option<&'static RequestIdEngine>` - Active global engine if initialized.
    #[inline(always)]
    pub fn get() -> Option<&'static RequestIdEngine> {
        GLOBAL_REQUEST_ID_ENGINE.get()
    }

    /// Returns the active request ID stored in `ctx`, using the global engine's configured attribute key when initialized.
    ///
    /// # Arguments
    ///
    /// - `&'a Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<&'a str>` - Borrowed active request ID string, if present.
    #[inline(always)]
    pub fn get_request_id(ctx: &Context) -> Option<&str> {
        if let Some(engine) = Self::get() {
            return engine.get_request_id(ctx);
        }
        find_attr_ref(ctx.get_attributes(), DEFAULT_ATTR_MAP_KEY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<String>())
            .map(String::as_str)
    }

    /// Returns the [`RequestIdDecision`] recorded on `ctx` by [`RequestIdRequestHook`], if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<RequestIdDecision>` - Recorded request ID decision.
    #[inline(always)]
    pub fn get_decision(ctx: &Context) -> Option<RequestIdDecision> {
        find_attr_ref(ctx.get_attributes(), DECISION_ATTR_MAP_KEY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<RequestIdDecision>())
            .copied()
    }

    /// Returns a point-in-time telemetry snapshot from the global engine, or zeroed defaults when uninitialized.
    ///
    /// # Returns
    ///
    /// - `RequestIdMetricsSnapshot` - Aggregated telemetry counters.
    #[inline]
    pub fn snapshot() -> RequestIdMetricsSnapshot {
        match Self::get() {
            Some(engine) => engine.snapshot(),
            None => RequestIdMetricsSnapshot::default(),
        }
    }
}

/// Implements [`ServerHook`] for [`RequestIdRequestHook`].
impl ServerHook for RequestIdRequestHook {
    /// Constructs a per-request [`RequestIdRequestHook`].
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

    /// Synchronously validates, generates, and propagates the request ID without creating an async future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` on all normal/monitor/skipped paths, or `None` when a `400 Bad Request` wire response must be flushed.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = RequestIdPlugin::get() else {
            return Some(Status::Continue);
        };
        engine.handle_request_sync(ctx)
    }

    /// Handles asynchronous `400 Bad Request` wire flushing when `try_handle_sync` rejected an invalid incoming ID.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when admitted, or `Status::Reject` after flushing `400 Bad Request`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = RequestIdPlugin::get() else {
            return Status::Continue;
        };
        if take_pending_reject(ctx) {
            engine.send_reject_400(stream, ctx).await;
            return Status::Reject;
        }
        if engine.handle_request_sync(ctx).is_some() {
            return Status::Continue;
        }
        let _: bool = take_pending_reject(ctx);
        engine.send_reject_400(stream, ctx).await;
        Status::Reject
    }
}

/// Implements [`ServerHook`] for [`RequestIdResponseHook`].
impl ServerHook for RequestIdResponseHook {
    /// Constructs a per-response [`RequestIdResponseHook`].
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

    /// Synchronously echoes the active request ID response header with zero async future overhead.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request and response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = RequestIdPlugin::get() else {
            return Some(Status::Continue);
        };
        engine.handle_response_sync(ctx);
        Some(Status::Continue)
    }

    /// Echoes the active request ID response header when invoked directly via `handle`.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request and response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
