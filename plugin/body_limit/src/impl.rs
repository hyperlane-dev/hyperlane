use super::*;

/// Constructors for [`PrefixBodyLimit`].
impl PrefixBodyLimit {
    /// Creates a new [`PrefixBodyLimit`] rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix string.
    /// - `usize` - Maximum body bytes (`0` for unlimited).
    ///
    /// # Returns
    ///
    /// - `Self` - Prefix body limit rule.
    pub fn new<P>(prefix: P, max_bytes: usize) -> Self
    where
        P: Into<String>,
    {
        Self {
            prefix: prefix.into(),
            max_bytes,
        }
    }
}

/// Constructors for [`MimeBodyLimit`].
impl MimeBodyLimit {
    /// Creates a new [`MimeBodyLimit`] rule.
    ///
    /// # Arguments
    ///
    /// - `M` - MIME type or prefix (for example `"application/json"` or `"multipart/"`).
    /// - `usize` - Maximum body bytes (`0` for unlimited).
    ///
    /// # Returns
    ///
    /// - `Self` - MIME body limit rule.
    pub fn new<M>(mime_prefix: M, max_bytes: usize) -> Self
    where
        M: Into<String>,
    {
        Self {
            mime_prefix: mime_prefix.into(),
            max_bytes,
        }
    }
}

/// Default construction for [`BodyLimitConfig`].
impl Default for BodyLimitConfig {
    /// Constructs a [`BodyLimitConfig`] with a `1 MiB` default cap and JSON `413` responses.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            default_max_bytes: DEFAULT_MAX_BODY_BYTES,
            prefix_limits: Vec::new(),
            mime_limits: Vec::new(),
            check_content_length: true,
            reject_status: HttpStatus::PayloadTooLarge,
            reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
            reject_body: DEFAULT_REJECT_BODY.to_vec(),
        }
    }
}

/// Fluent builder methods for [`BodyLimitConfig`].
impl BodyLimitConfig {
    /// Sets the global default body size limit in bytes (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_default_max_bytes(mut self, max_bytes: usize) -> Self {
        self.set_default_max_bytes(max_bytes);
        self
    }

    /// Adds a segment-bounded path prefix body limit override.
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix.
    /// - `usize` - Maximum body bytes for matching routes (`0` = unlimited).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_prefix_limit<P>(mut self, prefix: P, max_bytes: usize) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_prefix_limits()
            .push(PrefixBodyLimit::new(prefix, max_bytes));
        self
    }

    /// Adds a MIME media-type body limit override.
    ///
    /// # Arguments
    ///
    /// - `M` - Exact MIME type or prefix (for example `"application/json"`).
    /// - `usize` - Maximum body bytes for matching media types (`0` = unlimited).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mime_limit<M>(mut self, mime_prefix: M, max_bytes: usize) -> Self
    where
        M: Into<String>,
    {
        self.get_mut_mime_limits()
            .push(MimeBodyLimit::new(mime_prefix, max_bytes));
        self
    }

    /// Customizes the rejection response status, content-type, and payload bytes.
    ///
    /// # Arguments
    ///
    /// - `HttpStatus` - HTTP rejection status code.
    /// - `C` - Content-Type header value.
    /// - `B` - Response body bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_response<C, B>(
        mut self,
        status: HttpStatus,
        content_type: C,
        body: B,
    ) -> Self
    where
        C: Into<String>,
        B: Into<Vec<u8>>,
    {
        self.set_reject_status(status)
            .set_reject_content_type(content_type.into())
            .set_reject_body(body.into());
        self
    }
}

/// Compilation and zero-allocation evaluation methods for [`BodyLimitPlugin`].
impl BodyLimitPlugin {
    /// Compiles `config` into sorted rule tables and a prebuilt `413` wire response.
    ///
    /// # Arguments
    ///
    /// - `BodyLimitConfig` - Body limit policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled body limit plugin.
    pub fn new(config: BodyLimitConfig) -> Self {
        let mut prefix_rules: Vec<(Box<[u8]>, usize)> = config
            .get_prefix_limits()
            .iter()
            .map(|r: &PrefixBodyLimit| {
                (
                    normalize_prefix(r.get_prefix())
                        .into_bytes()
                        .into_boxed_slice(),
                    r.get_max_bytes(),
                )
            })
            .collect();
        prefix_rules.sort_by_key(|a: &(Box<[u8]>, usize)| Reverse(a.0.len()));
        let mut mime_rules: Vec<(Box<[u8]>, usize)> = config
            .get_mime_limits()
            .iter()
            .filter(|r: &&MimeBodyLimit| !r.get_mime_prefix().trim().is_empty())
            .map(|r: &MimeBodyLimit| {
                (
                    r.get_mime_prefix()
                        .trim()
                        .to_ascii_lowercase()
                        .into_bytes()
                        .into_boxed_slice(),
                    r.get_max_bytes(),
                )
            })
            .collect();
        mime_rules.sort_by_key(|a: &(Box<[u8]>, usize)| Reverse(a.0.len()));
        let mut resp: Response = Response::default();
        resp.set_status_code(config.get_reject_status().code())
            .set_header(CONTENT_TYPE, config.get_reject_content_type())
            .set_body(config.get_reject_body().clone());
        let prebuilt_reject_wire: Vec<u8> = resp.build();
        let default_max_bytes: usize = config.get_default_max_bytes();
        let check_content_length: bool = config.get_check_content_length();
        let has_overrides: bool = !prefix_rules.is_empty() || !mime_rules.is_empty();
        let mut prefix_first_mask: u64 = 0;
        let mut has_root_prefix: bool = false;
        let mut min_prefix_len: usize = usize::MAX;
        for (pb, _) in &prefix_rules {
            min_prefix_len = min_prefix_len.min(pb.len());
            if pb.len() == 1 {
                has_root_prefix = true;
            } else {
                prefix_first_mask |= mask64_bit(pb[1]);
            }
        }
        let mut mime_first_mask: u64 = 0;
        let mut min_mime_len: usize = usize::MAX;
        let mut mime_rules_clean: bool = true;
        for (mb, _) in &mime_rules {
            min_mime_len = min_mime_len.min(mb.len());
            if mb
                .iter()
                .any(|&b: &u8| b == ASCII_SEMI || b.is_ascii_whitespace())
            {
                mime_rules_clean = false;
            }
            mime_first_mask |= mask64_bit(mb[0]) | mask64_bit(mb[0].to_ascii_uppercase());
        }
        let mut min_nonzero_limit: usize = if default_max_bytes > 0 {
            default_max_bytes
        } else {
            usize::MAX
        };
        for (_, limit) in &prefix_rules {
            if *limit > 0 {
                min_nonzero_limit = min_nonzero_limit.min(*limit);
            }
        }
        for (_, limit) in &mime_rules {
            if *limit > 0 {
                min_nonzero_limit = min_nonzero_limit.min(*limit);
            }
        }
        Self {
            default_max_bytes,
            check_content_length,
            has_overrides,
            has_root_prefix,
            mime_rules_clean,
            prefix_first_mask,
            min_prefix_len,
            mime_first_mask,
            min_mime_len,
            min_nonzero_limit,
            prefix_rules: prefix_rules.into_boxed_slice(),
            mime_rules: mime_rules.into_boxed_slice(),
            prebuilt_reject_wire,
            config,
        }
    }

    /// Initializes the global [`BodyLimitPlugin`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `BodyLimitConfig` - Body limit configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the global plugin.
    pub fn init(config: BodyLimitConfig) -> &'static Self {
        BODY_LIMIT_PLUGIN.get_or_init(|| Self::new(config))
    }

    /// Returns the initialized global [`BodyLimitPlugin`], if configured.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        BODY_LIMIT_PLUGIN.get()
    }

    /// Returns the retained configuration.
    ///
    /// # Returns
    ///
    /// - `&BodyLimitConfig` - Source configuration.
    pub fn get_config(&self) -> &BodyLimitConfig {
        let Self { config, .. } = self;
        config
    }

    /// Returns the prebuilt rejection HTTP wire bytes.
    ///
    /// # Returns
    ///
    /// - `&[u8]` - Pre-serialized `413` wire response.
    #[inline(always)]
    pub fn get_prebuilt_reject_wire(&self) -> &[u8] {
        let Self {
            prebuilt_reject_wire,
            ..
        } = self;
        prebuilt_reject_wire
    }

    /// Resolves any matching prefix body limit override using the 256-bit prefilter mask.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Matched prefix limit in bytes, or `None`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn match_prefix_limit(&self, path: &str) -> Option<usize> {
        let Self {
            prefix_rules,
            prefix_first_mask,
            has_root_prefix,
            min_prefix_len,
            ..
        } = self;
        let pb: &[u8] = path.as_bytes();
        if pb.len() < *min_prefix_len {
            return None;
        }
        if !*has_root_prefix && (*prefix_first_mask & mask64_bit(pb[1])) == 0 {
            return None;
        }
        for (prefix, limit) in prefix_rules.iter() {
            if path_matches_prefix_bytes(pb, prefix) {
                return Some(*limit);
            }
        }
        None
    }

    /// Resolves any matching MIME body limit override from a raw `Content-Type` slice.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `Content-Type` header value slice.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Matched MIME limit in bytes, or `None`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn match_mime_limit(&self, raw_ct: &str) -> Option<usize> {
        let Self {
            mime_rules,
            mime_rules_clean,
            mime_first_mask,
            min_mime_len,
            ..
        } = self;
        let mb: &[u8] = if *mime_rules_clean {
            trim_ascii_fast(raw_ct.as_bytes())
        } else {
            extract_media_type_str(raw_ct)?.as_bytes()
        };
        if mb.len() < *min_mime_len || (*mime_first_mask & mask64_bit(mb[0])) == 0 {
            return None;
        }
        for (mpb, limit) in mime_rules.iter() {
            if mb.len() >= mpb.len() && eq_ignore_ascii_case_lower(&mb[..mpb.len()], mpb) {
                return Some(*limit);
            }
        }
        None
    }

    /// Resolves the effective body limit in bytes for `request`.
    ///
    /// Longest-prefix path override takes precedence over MIME overrides, which
    /// take precedence over `default_max_bytes`.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `usize` - Effective limit in bytes (`0` means unlimited).
    #[inline(always)]
    pub fn effective_limit(&self, request: &Request) -> usize {
        let Self {
            default_max_bytes,
            has_overrides,
            mime_rules,
            ..
        } = self;
        if !*has_overrides {
            return *default_max_bytes;
        }
        if let Some(limit) = self.match_prefix_limit(request.get_path()) {
            return limit;
        }
        if !mime_rules.is_empty()
            && let Some(raw_ct) = find_header_back(request.get_headers(), CONTENT_TYPE)
            && let Some(limit) = self.match_mime_limit(raw_ct)
        {
            return limit;
        }
        *default_max_bytes
    }

    /// Fast lower-bound admission check skipping path/MIME rule resolution when size cannot exceed any limit.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when guaranteed allowed under every configured rule; `false` when full evaluation is required.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn is_definitely_allowed(&self, request: &Request) -> bool {
        let Self {
            min_nonzero_limit,
            check_content_length,
            ..
        } = self;
        let bound: usize = *min_nonzero_limit;
        if bound == usize::MAX {
            return true;
        }
        if request.get_body().len() > bound {
            return false;
        }
        if *check_content_length
            && let Some(raw_cl) = find_header_back(request.get_headers(), CONTENT_LENGTH)
            && let Some(declared) = parse_content_length_str(raw_cl)
            && declared > bound
        {
            return false;
        }
        true
    }

    /// Evaluates whether `request` satisfies its effective body size limit.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `BodyLimitDecision` - Allow or Reject decision with observed size.
    #[inline(always)]
    pub fn evaluate(&self, request: &Request) -> BodyLimitDecision {
        let Self {
            default_max_bytes,
            check_content_length,
            has_overrides,
            mime_rules,
            ..
        } = self;
        let headers: &RequestHeaders = request.get_headers();
        let (limit, cl_scanned, pre_cl): (usize, bool, Option<&str>) = if !*has_overrides {
            (*default_max_bytes, false, None)
        } else if let Some(pref_limit) = self.match_prefix_limit(request.get_path()) {
            (pref_limit, false, None)
        } else if !mime_rules.is_empty() {
            let (raw_ct, raw_cl): (Option<&str>, Option<&str>) =
                scan_ct_and_cl(headers, *check_content_length);
            let resolved: usize = raw_ct
                .and_then(|ct: &str| self.match_mime_limit(ct))
                .unwrap_or(*default_max_bytes);
            (resolved, true, raw_cl)
        } else {
            (*default_max_bytes, false, None)
        };
        if limit == 0 {
            return BodyLimitDecision::Allow { limit_bytes: 0 };
        }
        let body_len: usize = request.get_body().len();
        if body_len > limit {
            return BodyLimitDecision::Reject {
                limit_bytes: limit,
                observed_bytes: body_len,
            };
        }
        if *check_content_length {
            let raw_cl_opt: Option<&str> = if cl_scanned {
                pre_cl
            } else {
                find_header_back(headers, CONTENT_LENGTH)
            };
            if let Some(raw_cl) = raw_cl_opt
                && let Some(declared) = parse_content_length_str(raw_cl)
                && declared > limit
            {
                return BodyLimitDecision::Reject {
                    limit_bytes: limit,
                    observed_bytes: declared,
                };
            }
        }
        BodyLimitDecision::Allow { limit_bytes: limit }
    }
}

/// Implements [`ServerHook`] for [`BodyLimitHook`].
impl ServerHook for BodyLimitHook {
    /// Constructs a per-request [`BodyLimitHook`].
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

    /// Synchronously enforces request body size limits on admitted/unconfigured paths without async futures.
    ///
    /// Stashes synchronous `413` rejections in `ctx` before returning `None` so [`BodyLimitHook::handle`]
    /// transmits the prebuilt wire immediately without re-evaluating limits or `Content-Length`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when unconfigured or permitted, or `None` when rejected.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = BodyLimitPlugin::get() else {
            return Some(Status::Continue);
        };
        if plugin.is_definitely_allowed(ctx.get_request()) {
            return Some(Status::Continue);
        }
        match plugin.evaluate(ctx.get_request()) {
            BodyLimitDecision::Allow { .. } => Some(Status::Continue),
            BodyLimitDecision::Reject { .. } => {
                stash_body_limit_reject(ctx);
                None
            }
        }
    }

    /// Checks request body and declared `Content-Length` against configured caps.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when permitted; `Status::Reject` after sending `413`.
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = BodyLimitPlugin::get() else {
            return Status::Continue;
        };
        if take_body_limit_reject(ctx) {
            let _: Result<(), ResponseError> =
                stream.try_send(plugin.get_prebuilt_reject_wire()).await;
            return Status::Reject;
        }
        match plugin.evaluate(ctx.get_request()) {
            BodyLimitDecision::Allow { .. } => Status::Continue,
            BodyLimitDecision::Reject { .. } => {
                let _: Result<(), ResponseError> =
                    stream.try_send(plugin.get_prebuilt_reject_wire()).await;
                Status::Reject
            }
        }
    }
}
