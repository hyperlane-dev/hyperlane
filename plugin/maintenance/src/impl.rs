use super::*;

/// Default construction for [`MaintenanceConfig`].
impl Default for MaintenanceConfig {
    /// Builds an active default [`MaintenanceConfig`] with JSON `503` wire templates.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            initial_mode: MaintenanceMode::Active,
            exempt_paths: Vec::new(),
            exempt_prefixes: Vec::new(),
            bypass_header: DEFAULT_BYPASS_HEADER.to_owned(),
            bypass_tokens: Vec::new(),
            status: HttpStatus::ServiceUnavailable,
            retry_after_secs: Some(DEFAULT_RETRY_AFTER_SECS),
            content_type: DEFAULT_MAINTENANCE_CONTENT_TYPE.to_owned(),
            maintenance_body: DEFAULT_MAINTENANCE_BODY.to_vec(),
            read_only_body: DEFAULT_READ_ONLY_BODY.to_vec(),
        }
    }
}

/// Fluent builder helpers for [`MaintenanceConfig`].
impl MaintenanceConfig {
    /// Sets the initial operating mode.
    ///
    /// # Arguments
    ///
    /// - `MaintenanceMode` - Initial mode on plugin initialization.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_initial_mode(mut self, mode: MaintenanceMode) -> Self {
        self.set_initial_mode(mode);
        self
    }

    /// Sets exact exempt paths that bypass maintenance enforcement.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of exact paths.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_exempt_paths(paths.into_iter().map(Into::into).collect());
        self
    }

    /// Sets segment-bounded path prefixes exempted from maintenance enforcement.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of path prefixes.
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

    /// Configures the bypass header name and allowed secret tokens.
    ///
    /// # Arguments
    ///
    /// - `H` - Bypass header name.
    /// - `I` - Iterator of secret bypass tokens.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_bypass_tokens<H, I, S>(mut self, header_name: H, tokens: I) -> Self
    where
        H: Into<String>,
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_bypass_header(header_name.into())
            .set_bypass_tokens(tokens.into_iter().map(Into::into).collect());
        self
    }

    /// Configures the optional `Retry-After` header duration in seconds.
    ///
    /// # Arguments
    ///
    /// - `Option<u64>` - Seconds until retry, or `None` to omit `Retry-After`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_retry_after_secs(mut self, secs: Option<u64>) -> Self {
        self.set_retry_after_secs(secs);
        self
    }

    /// Configures custom rejection bodies and `Content-Type`.
    ///
    /// # Arguments
    ///
    /// - `C` - Content-Type header value.
    /// - `B1` - Full maintenance rejection body.
    /// - `B2` - Read-only rejection body.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_bodies<C, B1, B2>(
        mut self,
        content_type: C,
        maintenance_body: B1,
        read_only_body: B2,
    ) -> Self
    where
        C: Into<String>,
        B1: Into<Vec<u8>>,
        B2: Into<Vec<u8>>,
    {
        self.set_content_type(content_type.into())
            .set_maintenance_body(maintenance_body.into())
            .set_read_only_body(read_only_body.into());
        self
    }
}

/// Compiled evaluation and runtime switching methods for [`MaintenancePlugin`].
impl MaintenancePlugin {
    /// Compiles a standalone [`MaintenancePlugin`] from `config`.
    ///
    /// # Arguments
    ///
    /// - `MaintenanceConfig` - Maintenance policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled lock-free maintenance gate.
    pub fn new(config: MaintenanceConfig) -> Self {
        let initial: u8 = mode_to_u8(config.get_initial_mode());
        let bypass_header_lower: String = config.get_bypass_header().trim().to_ascii_lowercase();
        let bypass_tokens: Box<[Box<[u8]>]> = config
            .get_bypass_tokens()
            .iter()
            .filter(|t: &&String| !t.is_empty())
            .map(|t: &String| t.as_bytes().to_vec().into_boxed_slice())
            .collect::<Vec<Box<[u8]>>>()
            .into_boxed_slice();
        let mut bypass_token_len_mask: u64 = 0;
        let mut min_bypass_token_len: usize = usize::MAX;
        let mut max_bypass_token_len: usize = 0;
        for token in bypass_tokens.iter() {
            let tlen: usize = token.len();
            if tlen < min_bypass_token_len {
                min_bypass_token_len = tlen;
            }
            if tlen > max_bypass_token_len {
                max_bypass_token_len = tlen;
            }
            if tlen < 64 {
                bypass_token_len_mask |= 1u64 << tlen;
            }
        }
        let mut unique_exempt: Vec<String> = config
            .get_exempt_paths()
            .iter()
            .filter(|p: &&String| !p.is_empty())
            .cloned()
            .collect();
        unique_exempt.sort_unstable();
        unique_exempt.dedup();
        let exact_list: Vec<Box<str>> = unique_exempt
            .iter()
            .map(|p: &String| p.as_str().into())
            .collect();
        let (exempt_small, exempt_set): (Box<[Box<str>]>, Option<HashSetXxHash3_64<String>>) =
            if unique_exempt.len() <= EXEMPT_SET_THRESHOLD {
                (
                    unique_exempt
                        .into_iter()
                        .map(String::into_boxed_str)
                        .collect::<Vec<Box<str>>>()
                        .into_boxed_slice(),
                    None,
                )
            } else {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for path in unique_exempt {
                    set.insert(path);
                }
                (Box::new([]), Some(set))
            };
        let exempt_prefixes: Box<[Box<str>]> = config
            .get_exempt_prefixes()
            .iter()
            .filter(|p: &&String| !p.trim().is_empty())
            .map(|p: &String| normalize_prefix(p).into_boxed_str())
            .collect::<Vec<Box<str>>>()
            .into_boxed_slice();
        let (exempt_exact_mask, has_root_exact_exempt): ([u64; 4], bool) =
            build_prefix_filter_meta(&exact_list);
        let mut exempt_exact_len_mask: u64 = 0;
        let mut min_exempt_len: usize = usize::MAX;
        let mut max_exempt_len: usize = 0;
        for p in &exact_list {
            let plen: usize = p.len();
            if plen < min_exempt_len {
                min_exempt_len = plen;
            }
            if plen > max_exempt_len {
                max_exempt_len = plen;
            }
            if plen < 64 {
                exempt_exact_len_mask |= 1u64 << plen;
            }
        }
        let (exempt_prefix_mask, has_root_prefix_exempt): ([u64; 4], bool) =
            build_prefix_filter_meta(&exempt_prefixes);
        let mut min_exempt_prefix_len: usize = usize::MAX;
        for p in exempt_prefixes.iter() {
            if p.len() < min_exempt_prefix_len {
                min_exempt_prefix_len = p.len();
            }
        }
        let has_exemptions: bool = !exact_list.is_empty() || !exempt_prefixes.is_empty();
        let maintenance_wire: Vec<u8> = build_reject_wire(
            config.get_status(),
            config.get_content_type(),
            config.try_get_retry_after_secs(),
            config.get_maintenance_body(),
        );
        let read_only_wire: Vec<u8> = build_reject_wire(
            config.get_status(),
            config.get_content_type(),
            config.try_get_retry_after_secs(),
            config.get_read_only_body(),
        );
        Self {
            config,
            mode: AtomicU8::new(initial),
            bypass_header_lower,
            bypass_tokens,
            bypass_token_len_mask,
            min_bypass_token_len,
            max_bypass_token_len,
            exempt_small,
            exempt_set,
            exempt_exact_mask,
            exempt_exact_len_mask,
            min_exempt_len,
            max_exempt_len,
            has_root_exact_exempt,
            exempt_prefixes,
            exempt_prefix_mask,
            min_exempt_prefix_len,
            has_root_prefix_exempt,
            has_exemptions,
            maintenance_wire,
            read_only_wire,
        }
    }

    /// Initializes the global [`MaintenancePlugin`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `MaintenanceConfig` - Maintenance configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the global plugin.
    pub fn init(config: MaintenanceConfig) -> &'static Self {
        MAINTENANCE_PLUGIN.get_or_init(|| Self::new(config))
    }

    /// Returns the initialized global [`MaintenancePlugin`], if configured.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        MAINTENANCE_PLUGIN.get()
    }

    /// Returns the retained source configuration.
    ///
    /// # Returns
    ///
    /// - `&MaintenanceConfig` - Source configuration.
    pub fn get_config(&self) -> &MaintenanceConfig {
        let Self { config, .. } = self;
        config
    }

    /// Reads the current live [`MaintenanceMode`] with lock-free atomic acquire semantics.
    ///
    /// # Returns
    ///
    /// - `MaintenanceMode` - Active operating mode.
    #[inline(always)]
    pub fn current_mode(&self) -> MaintenanceMode {
        let Self { mode, .. } = self;
        mode_from_u8(mode.load(Ordering::Relaxed))
    }

    /// Atomically switches the live [`MaintenanceMode`] without restarting the server.
    ///
    /// # Arguments
    ///
    /// - `MaintenanceMode` - New operating mode.
    #[inline(always)]
    pub fn set_mode(&self, next: MaintenanceMode) {
        let Self { mode, .. } = self;
        mode.store(mode_to_u8(next), Ordering::Release);
    }

    /// Convenience helper updating the global singleton mode when initialized.
    ///
    /// # Arguments
    ///
    /// - `MaintenanceMode` - New operating mode.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the global plugin was initialized and updated.
    pub fn switch_global_mode(next: MaintenanceMode) -> bool {
        if let Some(plugin) = Self::get() {
            plugin.set_mode(next);
            true
        } else {
            false
        }
    }

    /// Reports whether `path` matches an exempt exact path or prefix.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when exempted.
    #[inline]
    pub fn is_path_exempt(&self, path: &str) -> bool {
        let Self {
            exempt_small,
            exempt_set,
            exempt_exact_mask,
            exempt_exact_len_mask,
            min_exempt_len,
            max_exempt_len,
            has_root_exact_exempt,
            exempt_prefixes,
            exempt_prefix_mask,
            min_exempt_prefix_len,
            has_root_prefix_exempt,
            has_exemptions,
            ..
        } = self;
        if !*has_exemptions {
            return false;
        }
        if *has_root_prefix_exempt {
            return true;
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if plen < 2 {
            return *has_root_exact_exempt && plen == 1 && pb[0] == b'/';
        }
        let b1: u8 = pb[1];
        if plen >= *min_exempt_len
            && plen <= *max_exempt_len
            && (plen >= 64 || (*exempt_exact_len_mask & (1u64 << plen)) != 0)
            && mask256_contains(exempt_exact_mask, b1)
            && (if let Some(set) = exempt_set {
                set.contains(path)
            } else {
                let last: u8 = pb[plen - 1];
                exempt_small.iter().map(Box::as_ref).any(|exact: &str| {
                    let eb: &[u8] = exact.as_bytes();
                    eb.len() == plen && eb[plen - 1] == last && eb == pb
                })
            })
        {
            return true;
        }
        !exempt_prefixes.is_empty()
            && plen >= *min_exempt_prefix_len
            && mask256_contains(exempt_prefix_mask, b1)
            && exempt_prefixes
                .iter()
                .map(Box::as_ref)
                .any(|prefix: &str| path_matches_prefix(path, prefix))
    }

    /// Reports whether `request` presents a valid bypass secret token.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when a configured bypass token matches in constant time.
    #[inline]
    pub fn has_valid_bypass_token(&self, request: &Request) -> bool {
        let Self {
            bypass_header_lower,
            bypass_tokens,
            bypass_token_len_mask,
            min_bypass_token_len,
            max_bypass_token_len,
            ..
        } = self;
        if bypass_tokens.is_empty() || bypass_header_lower.is_empty() {
            return false;
        }
        let headers: &RequestHeaders = request.get_headers();
        if headers.is_empty() {
            return false;
        }
        let values: &VecDeque<String> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
            let bb: &[u8] = bypass_header_lower.as_bytes();
            let blen: usize = bb.len();
            let mut found: Option<&VecDeque<String>> = None;
            for (k, v) in headers.iter() {
                if k.len() == blen && k.as_bytes() == bb {
                    found = Some(v);
                    break;
                }
            }
            let Some(vals) = found else {
                return false;
            };
            vals
        } else {
            let Some(vals) = headers.get(bypass_header_lower.as_str()) else {
                return false;
            };
            vals
        };
        let Some(candidate) = values.back() else {
            return false;
        };
        let cand_bytes: &[u8] = candidate.trim_ascii().as_bytes();
        let clen: usize = cand_bytes.len();
        if clen < *min_bypass_token_len
            || clen > *max_bypass_token_len
            || (clen < 64 && (*bypass_token_len_mask & (1u64 << clen)) == 0)
        {
            return false;
        }
        let mut matched: bool = false;
        for secret in bypass_tokens.iter() {
            if secret.len() == clen {
                matched |= constant_time_eq(cand_bytes, secret);
            }
        }
        matched
    }

    /// Evaluates whether `request` is allowed, bypassed, or rejected.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `MaintenanceDecision` - Admission decision.
    #[inline]
    pub fn evaluate(&self, request: &Request) -> MaintenanceDecision {
        let current: MaintenanceMode = self.current_mode();
        if current == MaintenanceMode::Active {
            return MaintenanceDecision::Allow;
        }
        if current == MaintenanceMode::ReadOnly && is_read_only_method(request.get_method()) {
            return MaintenanceDecision::Allow;
        }
        if self.is_path_exempt(request.get_path()) || self.has_valid_bypass_token(request) {
            return MaintenanceDecision::Bypassed;
        }
        if current == MaintenanceMode::ReadOnly {
            MaintenanceDecision::RejectReadOnly
        } else {
            MaintenanceDecision::RejectMaintenance
        }
    }

    /// Returns the prebuilt rejection wire bytes for a rejected [`MaintenanceDecision`].
    ///
    /// # Arguments
    ///
    /// - `MaintenanceDecision` - Rejection decision.
    ///
    /// # Returns
    ///
    /// - `&[u8]` - Pre-serialized HTTP wire bytes.
    #[inline]
    pub fn reject_wire(&self, decision: MaintenanceDecision) -> &[u8] {
        let Self {
            maintenance_wire,
            read_only_wire,
            ..
        } = self;
        match decision {
            MaintenanceDecision::RejectReadOnly => read_only_wire,
            _ => maintenance_wire,
        }
    }
}

/// Implements [`ServerHook`] for [`MaintenanceHook`].
impl ServerHook for MaintenanceHook {
    /// Constructs a per-request [`MaintenanceHook`].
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

    /// Synchronously admits active, unconfigured, exempt, and bypassed requests without async futures.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when admitted, or `None` when blocked.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = MaintenancePlugin::get() else {
            return Some(Status::Continue);
        };
        if plugin.current_mode() == MaintenanceMode::Active {
            return Some(Status::Continue);
        }
        let decision: MaintenanceDecision = plugin.evaluate(ctx.get_request());
        match decision {
            MaintenanceDecision::Allow | MaintenanceDecision::Bypassed => Some(Status::Continue),
            MaintenanceDecision::RejectReadOnly | MaintenanceDecision::RejectMaintenance => {
                stash_reject_decision(ctx, decision);
                None
            }
        }
    }

    /// Fast-path checks the atomic maintenance mode and short-circuits blocked requests with prebuilt `503` wire bytes.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when admitted; `Status::Reject` when blocked.
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = MaintenancePlugin::get() else {
            return Status::Continue;
        };
        let decision: MaintenanceDecision = match take_reject_decision(ctx) {
            Some(cached) => cached,
            None => plugin.evaluate(ctx.get_request()),
        };
        match decision {
            MaintenanceDecision::Allow | MaintenanceDecision::Bypassed => Status::Continue,
            MaintenanceDecision::RejectReadOnly | MaintenanceDecision::RejectMaintenance => {
                let wire: &[u8] = plugin.reject_wire(decision);
                let _: Result<(), ResponseError> = stream.try_send(wire).await;
                Status::Reject
            }
        }
    }
}
