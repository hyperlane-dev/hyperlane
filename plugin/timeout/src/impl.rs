use super::*;

/// Formats [`TimeoutError`] for human-readable diagnostics.
impl Display for TimeoutError {
    /// Writes the timeout error message.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(ERR_DEADLINE_EXCEEDED)
    }
}

/// Marks [`TimeoutError`] as a standard error type.
impl Error for TimeoutError {}

/// Constructors for [`PrefixTimeout`].
impl PrefixTimeout {
    /// Creates a per-prefix timeout rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix.
    /// - `u64` - Timeout budget in milliseconds (`0` = disabled).
    ///
    /// # Returns
    ///
    /// - `Self` - Prefix timeout rule.
    pub fn new<P>(prefix: P, timeout_ms: u64) -> Self
    where
        P: Into<String>,
    {
        Self {
            prefix: prefix.into(),
            timeout_ms,
        }
    }
}

/// Runtime deadline queries for [`RequestDeadline`].
impl RequestDeadline {
    /// Creates a [`RequestDeadline`] starting at `now` with `budget_ms` milliseconds.
    ///
    /// # Arguments
    ///
    /// - `Instant` - Start timestamp.
    /// - `u64` - Budget in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed deadline.
    #[inline(always)]
    pub fn from_instant(now: Instant, budget_ms: u64) -> Self {
        let dur: Duration = Duration::from_millis(budget_ms);
        let deadline: Instant = now.checked_add(dur).unwrap_or(now);
        Self {
            started_at: now,
            deadline,
            budget_ms,
        }
    }

    /// Retrieves the active [`RequestDeadline`] from `ctx`, if set.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Request deadline metadata.
    #[inline(always)]
    pub fn from_context(ctx: &Context) -> Option<Self> {
        find_deadline_ref(ctx)
    }

    /// Returns the remaining duration before expiry (`Duration::ZERO` once expired).
    ///
    /// # Returns
    ///
    /// - `Duration` - Remaining time budget.
    #[inline(always)]
    pub fn remaining(&self) -> Duration {
        self.get_deadline()
            .saturating_duration_since(Instant::now())
    }

    /// Returns the elapsed duration since the request entered [`TimeoutRequestHook`].
    ///
    /// # Returns
    ///
    /// - `Duration` - Elapsed time.
    #[inline(always)]
    pub fn elapsed(&self) -> Duration {
        self.get_started_at().elapsed()
    }

    /// Reports whether the deadline has expired.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `Instant::now() >= deadline`.
    #[inline(always)]
    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.get_deadline()
    }
}

/// Default construction for [`TimeoutConfig`].
impl Default for TimeoutConfig {
    /// Constructs a [`TimeoutConfig`] with a `30_000` ms default budget and `504` responses.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            default_timeout_ms: DEFAULT_TIMEOUT_MS,
            prefix_timeouts: Vec::new(),
            honor_client_header: true,
            client_header_name: DEFAULT_TIMEOUT_HEADER.to_owned(),
            expose_remaining_header: false,
            timeout_status: HttpStatus::GatewayTimeout,
            timeout_content_type: DEFAULT_TIMEOUT_CONTENT_TYPE.to_owned(),
            timeout_body: DEFAULT_TIMEOUT_BODY.to_vec(),
        }
    }
}

/// Fluent builder helpers for [`TimeoutConfig`].
impl TimeoutConfig {
    /// Sets the global default timeout budget in milliseconds (`0` = disabled).
    ///
    /// # Arguments
    ///
    /// - `u64` - Timeout budget in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_default_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.set_default_timeout_ms(timeout_ms);
        self
    }

    /// Adds a segment-bounded path prefix timeout override.
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix.
    /// - `u64` - Timeout budget in milliseconds (`0` = disabled).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_prefix_timeout<P>(mut self, prefix: P, timeout_ms: u64) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_prefix_timeouts()
            .push(PrefixTimeout::new(prefix, timeout_ms));
        self
    }

    /// Enables or disables honoring tighter client `X-Request-Timeout` headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether client header clamping is enabled.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_honor_client_header(mut self, enabled: bool) -> Self {
        self.set_honor_client_header(enabled);
        self
    }

    /// Enables or disables emitting `x-timeout-remaining-ms` on non-expired responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to expose remaining budget header.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_expose_remaining_header(mut self, enabled: bool) -> Self {
        self.set_expose_remaining_header(enabled);
        self
    }
}

/// Compiled budget resolution and response enforcement for [`TimeoutPlugin`].
impl TimeoutPlugin {
    /// Parses a client timeout header value (`"5000"`, `"500ms"`, `"5s"`) into milliseconds.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw header value.
    ///
    /// # Returns
    ///
    /// - `Option<u64>` - Parsed positive duration in milliseconds.
    #[inline]
    pub fn parse_timeout_header_ms(raw: &str) -> Option<u64> {
        parse_timeout_header_bytes(raw.as_bytes())
    }

    /// Executes `future` bounded by the [`RequestDeadline`] attached to `ctx`.
    ///
    /// If no deadline is attached to `ctx`, `future` runs without an extra timeout wrapper.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    /// - `F` - Async operation to bound.
    ///
    /// # Returns
    ///
    /// - `Result<T, TimeoutError>` - Future output or [`TimeoutError::DeadlineExceeded`].
    pub async fn timeout_future<F, T>(ctx: &Context, future: F) -> Result<T, TimeoutError>
    where
        F: Future<Output = T>,
    {
        let Some(deadline) = RequestDeadline::from_context(ctx) else {
            return Ok(future.await);
        };
        let remaining: Duration = deadline.remaining();
        if remaining.is_zero() {
            return Err(TimeoutError::DeadlineExceeded);
        }
        timeout(remaining, future)
            .await
            .map_err(|_| TimeoutError::DeadlineExceeded)
    }

    /// Compiles a standalone [`TimeoutPlugin`] from `config`.
    ///
    /// # Arguments
    ///
    /// - `TimeoutConfig` - Timeout configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled plugin.
    pub fn new(config: TimeoutConfig) -> Self {
        let mut normalized: Vec<(String, u64)> = config
            .get_prefix_timeouts()
            .iter()
            .map(|r: &PrefixTimeout| (normalize_prefix(r.get_prefix()), r.get_timeout_ms()))
            .collect();
        normalized.sort_by_key(|a: &(String, u64)| Reverse(a.0.len()));
        let total_arena_bytes: usize = normalized
            .iter()
            .map(|(p, _): &(String, u64)| p.len())
            .sum();
        let mut arena_vec: Vec<u8> = Vec::with_capacity(total_arena_bytes);
        let mut prefix_rules: Vec<CompiledPrefixRule> = Vec::with_capacity(normalized.len());
        for (prefix, timeout_ms) in normalized {
            let offset: u32 = arena_vec.len() as u32;
            let len: u32 = prefix.len() as u32;
            arena_vec.extend_from_slice(prefix.as_bytes());
            prefix_rules.push(CompiledPrefixRule {
                offset,
                len,
                timeout_ms,
            });
        }
        let prefix_arena: Box<[u8]> = arena_vec.into_boxed_slice();
        let prefix_rules: Box<[CompiledPrefixRule]> = prefix_rules.into_boxed_slice();
        let (prefix_first_mask, has_root_prefix, min_prefix_len): ([u64; 4], bool, usize) =
            build_prefix_filter(&prefix_arena, &prefix_rules);
        let client_header_lower: String =
            config.get_client_header_name().trim().to_ascii_lowercase();
        let client_header_len: usize = client_header_lower.len();
        let default_timeout_ms: u64 = config.get_default_timeout_ms();
        let honor_client_header: bool =
            config.get_honor_client_header() && !client_header_lower.is_empty();
        let no_prefix_no_client: bool = prefix_rules.is_empty() && !honor_client_header;
        let expose_remaining_header: bool = config.get_expose_remaining_header();
        Self {
            config,
            prefix_arena,
            prefix_rules,
            prefix_first_mask,
            has_root_prefix,
            min_prefix_len,
            client_header_lower,
            client_header_len,
            default_timeout_ms,
            honor_client_header,
            no_prefix_no_client,
            expose_remaining_header,
        }
    }

    /// Initializes the global [`TimeoutPlugin`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `TimeoutConfig` - Timeout configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the global plugin.
    pub fn init(config: TimeoutConfig) -> &'static Self {
        TIMEOUT_PLUGIN.get_or_init(|| Self::new(config))
    }

    /// Returns the initialized global [`TimeoutPlugin`], if configured.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        TIMEOUT_PLUGIN.get()
    }

    /// Returns the retained source configuration.
    ///
    /// # Returns
    ///
    /// - `&TimeoutConfig` - Source configuration.
    pub fn get_config(&self) -> &TimeoutConfig {
        let Self { config, .. } = self;
        config
    }

    /// Resolves the effective timeout budget in milliseconds for `request` (`0` = no timeout).
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `u64` - Effective budget in milliseconds.
    #[inline]
    pub fn resolve_budget_ms(&self, request: &Request) -> u64 {
        let Self {
            prefix_arena,
            prefix_rules,
            prefix_first_mask,
            has_root_prefix,
            min_prefix_len,
            client_header_lower,
            client_header_len,
            default_timeout_ms,
            honor_client_header,
            no_prefix_no_client,
            ..
        } = self;
        if *no_prefix_no_client {
            return *default_timeout_ms;
        }
        let mut base_ms: u64 = *default_timeout_ms;
        if !prefix_rules.is_empty() {
            let path_bytes: &[u8] = request.get_path().as_bytes();
            let may_match: bool = *has_root_prefix
                || (path_bytes.len() >= *min_prefix_len && {
                    let bit: usize = prefix_mix_bit(path_bytes, *min_prefix_len);
                    (prefix_first_mask[bit >> 6] & (1u64 << (bit & 63))) != 0
                });
            if may_match {
                for rule in prefix_rules.iter() {
                    let start: usize = rule.offset as usize;
                    let end: usize = start + (rule.len as usize);
                    if path_matches_prefix_bytes(path_bytes, &prefix_arena[start..end]) {
                        base_ms = rule.timeout_ms;
                        break;
                    }
                }
            }
        }
        if base_ms == 0 {
            return 0;
        }
        if *honor_client_header {
            let headers: &RequestHeaders = request.get_headers();
            if !headers.is_empty() {
                let raw_opt: Option<&str> = if headers.len() <= SMALL_MAP_CAP_LIMIT {
                    let target_len: usize = *client_header_len;
                    let target: &str = client_header_lower.as_str();
                    let mut found: Option<&str> = None;
                    for (k, vals) in headers.iter() {
                        if k.len() == target_len && k.as_str() == target {
                            found = vals.back().map(String::as_str);
                            break;
                        }
                    }
                    found
                } else {
                    find_client_header_large_cold(headers, client_header_lower.as_str())
                };
                if let Some(raw) = raw_opt
                    && let Some(client_ms) = TimeoutPlugin::parse_timeout_header_ms(raw)
                {
                    return base_ms.min(client_ms);
                }
            }
        }
        base_ms
    }

    /// Stores [`RequestDeadline`] in `ctx`, reusing any unique existing `Arc` slot or pooled key buffer.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request context.
    /// - `RequestDeadline` - Computed request deadline.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn put_deadline(ctx: &mut Context, deadline: RequestDeadline) {
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if !attrs.is_empty() && attrs.len() <= SMALL_MAP_CAP_LIMIT {
            let key_len: usize = ATTR_REQUEST_DEADLINE_MAP_KEY.len();
            for (k, slot) in attrs.iter_mut() {
                if k.len() == key_len && k.as_str() == ATTR_REQUEST_DEADLINE_MAP_KEY {
                    if let Some(any_mut) = Arc::get_mut(slot)
                        && let Some(existing) = any_mut.downcast_mut::<RequestDeadline>()
                    {
                        *existing = deadline;
                        return;
                    }
                    *slot = Arc::new(deadline);
                    return;
                }
            }
        }
        insert_deadline_cold(attrs, deadline);
    }

    /// Applies timeout error status and body onto `response` when a request deadline has expired.
    ///
    /// # Arguments
    ///
    /// - `&mut Response` - Outgoing HTTP response.
    pub fn apply_timeout_response(&self, response: &mut Response) {
        let Self { config, .. } = self;
        response
            .set_status_code(config.get_timeout_status().code())
            .set_header(CONTENT_TYPE, config.get_timeout_content_type())
            .set_body(config.get_timeout_body().as_slice());
    }

    /// Evaluates deadline expiration and optional remaining-budget header emission for `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    #[inline(always)]
    pub(crate) fn apply_response_hook(&self, ctx: &mut Context) {
        let Some(&deadline) = find_deadline_borrowed(ctx) else {
            return;
        };
        let now: Instant = Instant::now();
        if now >= deadline.get_deadline() {
            self.apply_timeout_response(ctx.get_mut_response());
        } else {
            let Self {
                expose_remaining_header,
                ..
            } = self;
            if *expose_remaining_header {
                let rem_dur: Duration = deadline.get_deadline().saturating_duration_since(now);
                let rem_ms: u64 = rem_dur
                    .as_secs()
                    .saturating_mul(1_000)
                    .saturating_add(u64::from(rem_dur.subsec_millis()));
                let mut buf: MaybeUninit<[u8; U64_STACK_BUF_LEN]> = MaybeUninit::uninit();
                let rem_str: &str = format_u64_decimal_stack(rem_ms, &mut buf);
                set_remaining_header_fast(ctx.get_mut_response().get_mut_headers(), rem_str);
            }
        }
    }
}

/// Implements [`ServerHook`] for [`TimeoutRequestHook`].
impl ServerHook for TimeoutRequestHook {
    /// Constructs a per-request [`TimeoutRequestHook`].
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

    /// Synchronously computes and attaches [`RequestDeadline`] to `ctx` without async futures.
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
        let Some(plugin) = TimeoutPlugin::get() else {
            return Some(Status::Continue);
        };
        let budget_ms: u64 = plugin.resolve_budget_ms(ctx.get_request());
        if budget_ms > 0 {
            let deadline: RequestDeadline =
                RequestDeadline::from_instant(Instant::now(), budget_ms);
            TimeoutPlugin::put_deadline(ctx, deadline);
        }
        Some(Status::Continue)
    }

    /// Computes and attaches [`RequestDeadline`] to `ctx`.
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

/// Implements [`ServerHook`] for [`TimeoutResponseHook`].
impl ServerHook for TimeoutResponseHook {
    /// Constructs a per-response [`TimeoutResponseHook`].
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

    /// Synchronously checks deadline expiration with a single clock read and optionally attaches remaining-budget headers.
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
        let Some(plugin) = TimeoutPlugin::get() else {
            return Some(Status::Continue);
        };
        plugin.apply_response_hook(ctx);
        Some(Status::Continue)
    }

    /// Checks deadline expiration and optionally attaches remaining-budget headers.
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
