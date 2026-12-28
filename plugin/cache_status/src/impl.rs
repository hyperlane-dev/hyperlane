use super::*;

/// Inherent methods for [`CacheForwardReason`].
impl CacheForwardReason {
    /// Returns the standardized RFC 9211 §2.2 wire token for this forward reason.
    ///
    /// # Returns
    ///
    /// - `&'static str` - RFC 9211 `fwd` token string.
    #[must_use]
    #[inline(always)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bypass => FWD_BYPASS,
            Self::Method => FWD_METHOD,
            Self::UriMiss => FWD_URI_MISS,
            Self::VaryMiss => FWD_VARY_MISS,
            Self::Miss => FWD_MISS,
            Self::Request => FWD_REQUEST,
            Self::Stale => FWD_STALE,
            Self::Partial => FWD_PARTIAL,
        }
    }
}

/// Implements [`Display`] for [`CacheForwardReason`].
impl Display for CacheForwardReason {
    /// Writes the standardized RFC 9211 token name.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Implements [`Display`] for [`CacheStatusConfigError`].
impl Display for CacheStatusConfigError {
    /// Formats a human-readable diagnostic for configuration validation failures.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let message: &str = match self {
            Self::InvalidCacheName => ERR_INVALID_CACHE_NAME,
            Self::InvalidPrefix => ERR_INVALID_PREFIX,
            Self::InvalidKey => ERR_INVALID_KEY,
            Self::InvalidDetail => ERR_INVALID_DETAIL,
            Self::InvalidForwardStatus => ERR_INVALID_FWD_STATUS,
            Self::AlreadyInitialized => ERR_ALREADY_INITIALIZED,
        };
        formatter.write_str(message)
    }
}

/// Implements [`Error`] for [`CacheStatusConfigError`].
impl Error for CacheStatusConfigError {}

/// Inherent constructors and fluent builders for [`CacheStatusContext`].
impl CacheStatusContext {
    /// Creates a recorded cache hit status (`; hit`).
    ///
    /// # Returns
    ///
    /// - `Self` - Recorded hit context.
    #[must_use]
    pub fn hit() -> Self {
        Self {
            recorded: true,
            hit: true,
            ..Self::default()
        }
    }

    /// Creates a recorded forwarded cache status (`; fwd=<reason>`).
    ///
    /// # Arguments
    ///
    /// - `CacheForwardReason` - Standardized RFC 9211 forward reason.
    ///
    /// # Returns
    ///
    /// - `Self` - Recorded forward context.
    #[must_use]
    pub fn forward(reason: CacheForwardReason) -> Self {
        Self {
            recorded: true,
            fwd: Some(reason),
            ..Self::default()
        }
    }

    /// Resets all fields in place for keep-alive reuse while keeping `key`/`detail` buffer capacity warm.
    pub fn reset_in_place(&mut self) {
        self.set_recorded(false);
        self.set_hit(false);
        self.set_fwd(None);
        self.set_fwd_status(None);
        self.set_ttl(None);
        self.set_stored(false);
        self.set_collapsed(false);
        self.set_key(None);
        self.set_detail(None);
    }

    /// Sets the upstream HTTP status code (`; fwd-status=<u16>`) fluently.
    ///
    /// # Arguments
    ///
    /// - `u16` - HTTP status code returned by the next hop (`100..=599`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated context.
    #[must_use]
    pub fn with_fwd_status(mut self, status: u16) -> Self {
        self.set_fwd_status(Some(status));
        self
    }

    /// Sets the remaining freshness TTL in seconds (`; ttl=<i64>`) fluently.
    ///
    /// # Arguments
    ///
    /// - `i64` - Remaining TTL in seconds (may be negative for stale responses).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated context.
    #[must_use]
    pub fn with_ttl(mut self, ttl_secs: i64) -> Self {
        self.set_ttl(Some(ttl_secs));
        self
    }

    /// Marks whether the cache stored the forwarded response (`; stored`) fluently.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether the response was stored.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated context.
    #[must_use]
    pub fn with_stored(mut self, stored: bool) -> Self {
        self.set_stored(stored);
        self
    }

    /// Marks whether concurrent requests were collapsed (`; collapsed`) fluently.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether request collapsing occurred.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated context.
    #[must_use]
    pub fn with_collapsed(mut self, collapsed: bool) -> Self {
        self.set_collapsed(collapsed);
        self
    }

    /// Sets the opaque cache key (`; key="<str>"`) fluently.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Cache key string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated context.
    #[must_use]
    pub fn with_key(mut self, key: impl Into<String>) -> Self {
        self.set_key(Some(key.into()));
        self
    }

    /// Sets the implementation-specific diagnostic detail (`; detail="<str>"`) fluently.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Diagnostic detail string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated context.
    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.set_detail(Some(detail.into()));
        self
    }
}

/// Inherent constructors and fluent builders for [`CacheStatusPathRule`].
impl CacheStatusPathRule {
    /// Creates an enabled path rule for `prefix`.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Segment-bounded path prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Enabled path rule inheriting global defaults.
    #[must_use]
    pub fn new(prefix: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
            cache_name: None,
            default_status: None,
            enabled: true,
            preserve_upstream: None,
            only_on_cacheable_status: None,
        }
    }

    /// Creates a disabled path rule suppressing `Cache-Status` emission for `prefix`.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Segment-bounded path prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Disabled path rule.
    #[must_use]
    pub fn disabled(prefix: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
            cache_name: None,
            default_status: None,
            enabled: false,
            preserve_upstream: None,
            only_on_cacheable_status: None,
        }
    }

    /// Overrides the cache identifier for matching paths.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Cache identifier name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    #[must_use]
    pub fn with_cache_name(mut self, name: impl Into<String>) -> Self {
        self.set_cache_name(Some(name.into()));
        self
    }

    /// Overrides the default [`CacheStatusContext`] for matching paths.
    ///
    /// # Arguments
    ///
    /// - `CacheStatusContext` - Default status emitted when unrecorded.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    #[must_use]
    pub fn with_default_status(mut self, status: CacheStatusContext) -> Self {
        self.set_default_status(Some(status));
        self
    }

    /// Overrides `preserve_upstream` for matching paths.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to append onto existing upstream `Cache-Status` headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    #[must_use]
    pub fn with_preserve_upstream(mut self, preserve: bool) -> Self {
        self.set_preserve_upstream(Some(preserve));
        self
    }

    /// Overrides `only_on_cacheable_status` for matching paths.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to restrict emission to cacheable HTTP status codes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    #[must_use]
    pub fn with_only_on_cacheable_status(mut self, only_cacheable: bool) -> Self {
        self.set_only_on_cacheable_status(Some(only_cacheable));
        self
    }
}

/// Implements [`Default`] for [`CacheStatusConfig`].
impl Default for CacheStatusConfig {
    /// Returns the default configuration (`hyperlane`, `fwd=miss`, `preserve_upstream=true`, `auto_derive_from_headers=true`).
    ///
    /// # Returns
    ///
    /// - `Self` - Default cache-status configuration.
    fn default() -> Self {
        Self {
            cache_name: DEFAULT_CACHE_NAME.to_owned(),
            default_status: CacheStatusContext::forward(CacheForwardReason::Miss),
            preserve_upstream: true,
            only_on_cacheable_status: false,
            auto_derive_from_headers: true,
            quote_cache_name: false,
            path_rules: Vec::new(),
        }
    }
}

/// Inherent constructors and fluent builders for [`CacheStatusConfig`].
impl CacheStatusConfig {
    /// Creates a new configuration with the given cache identifier.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - RFC 9211 cache identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Configuration using `cache_name`.
    #[must_use]
    pub fn new(cache_name: impl Into<String>) -> Self {
        Self {
            cache_name: cache_name.into(),
            ..Self::default()
        }
    }

    /// Creates a configuration from an operational [`CacheStatusPreset`].
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - RFC 9211 cache identifier.
    /// - `CacheStatusPreset` - Predefined operational behavior preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Preconfigured builder.
    #[must_use]
    pub fn from_preset(cache_name: impl Into<String>, preset: CacheStatusPreset) -> Self {
        let mut cfg: Self = Self::new(cache_name);
        match preset {
            CacheStatusPreset::OriginBypass => {
                cfg.set_default_status(CacheStatusContext::forward(CacheForwardReason::Bypass));
                cfg.set_auto_derive_from_headers(false);
            }
            CacheStatusPreset::EdgeMiss => {
                cfg.set_default_status(
                    CacheStatusContext::forward(CacheForwardReason::UriMiss).with_stored(true),
                );
            }
            CacheStatusPreset::EdgeHit => {
                cfg.set_default_status(CacheStatusContext::hit());
                cfg.set_auto_derive_from_headers(false);
            }
            CacheStatusPreset::AutoDerive => {
                cfg.set_default_status(CacheStatusContext::forward(CacheForwardReason::Miss));
                cfg.set_auto_derive_from_headers(true);
            }
        }
        cfg
    }

    /// Sets the default [`CacheStatusContext`] emitted when unrecorded.
    ///
    /// # Arguments
    ///
    /// - `CacheStatusContext` - Default status entry.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_default_status(mut self, status: CacheStatusContext) -> Self {
        self.set_default_status(status);
        self
    }

    /// Configures whether existing upstream `Cache-Status` headers are preserved and appended to.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to append onto upstream `Cache-Status` lists.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_preserve_upstream(mut self, preserve: bool) -> Self {
        self.set_preserve_upstream(preserve);
        self
    }

    /// Configures whether emission is restricted to RFC 9110 heuristically cacheable status codes.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to skip non-cacheable status codes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_only_on_cacheable_status(mut self, only_cacheable: bool) -> Self {
        self.set_only_on_cacheable_status(only_cacheable);
        self
    }

    /// Configures automatic derivation from `X-Cache`, `Age`, and `Cache-Control` response headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to enable automatic header derivation.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_auto_derive_from_headers(mut self, auto_derive: bool) -> Self {
        self.set_auto_derive_from_headers(auto_derive);
        self
    }

    /// Forces RFC 8941 quoted-string encoding for `cache_name` even when valid as a token.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to emit `"name"` instead of bare `name`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_quote_cache_name(mut self, quote: bool) -> Self {
        self.set_quote_cache_name(quote);
        self
    }

    /// Appends a segment-bounded [`CacheStatusPathRule`] override.
    ///
    /// # Arguments
    ///
    /// - `CacheStatusPathRule` - Path override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn add_path_rule(mut self, rule: CacheStatusPathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }
}

/// Inherent implementation of [`StackCacheStatusBuf`].
impl StackCacheStatusBuf {
    /// Creates an empty 512-byte uninitialized stack serializer with zero heap allocations.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty stack serializer.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn new() -> Self {
        Self {
            buf: [const { MaybeUninit::uninit() }; STACK_SERIALIZE_CAP],
            len: 0,
            overflow: None,
        }
    }

    /// Spills the currently initialized stack prefix into a heap `String` with capacity for `extra` bytes.
    ///
    /// # Arguments
    ///
    /// - `usize` - Additional bytes about to be appended.
    ///
    /// # Returns
    ///
    /// - `&mut String` - Mutable reference to the newly allocated overflow buffer.
    #[cold]
    #[inline(never)]
    fn spill(&mut self, extra: usize) -> &mut String {
        let Self { buf, len, overflow } = self;
        let cur_len: usize = *len;
        let mut spilled: String = String::with_capacity(cur_len + extra + 64);
        // SAFETY: `buf[..cur_len]` contains exclusively valid UTF-8 bytes written via `push_str`/`push_byte`.
        let prefix: &str = unsafe {
            let bytes: &[u8] = slice::from_raw_parts(buf.as_ptr().cast::<u8>(), cur_len);
            from_utf8_unchecked(bytes)
        };
        spilled.push_str(prefix);
        overflow.insert(spilled)
    }

    /// Appends a UTF-8 string slice into stack storage, spilling only when total length exceeds `512` bytes.
    ///
    /// # Arguments
    ///
    /// - `&str` - UTF-8 slice to append.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn push_str(&mut self, value: &str) {
        let bytes: &[u8] = value.as_bytes();
        let add: usize = bytes.len();
        let cur: usize = {
            let Self { len, overflow, .. } = self;
            if let Some(spilled) = overflow.as_mut() {
                spilled.push_str(value);
                return;
            }
            *len
        };
        if cur + add > STACK_SERIALIZE_CAP {
            self.spill(add).push_str(value);
            return;
        }
        let Self { buf, len, .. } = self;
        // SAFETY: `cur + add <= STACK_SERIALIZE_CAP`, non-overlapping, and `MaybeUninit<u8>` matches `u8`.
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), buf.as_mut_ptr().cast::<u8>().add(cur), add);
        }
        *len = cur + add;
    }

    /// Appends a single ASCII byte into stack storage directly without `push_str` indirection.
    ///
    /// # Arguments
    ///
    /// - `u8` - Valid ASCII byte (`< 0x80`).
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn push_byte(&mut self, byte: u8) {
        let cur: usize = {
            let Self { len, overflow, .. } = self;
            if let Some(spilled) = overflow.as_mut() {
                spilled.push(byte as char);
                return;
            }
            *len
        };
        if cur >= STACK_SERIALIZE_CAP {
            self.spill(1).push(byte as char);
            return;
        }
        let Self { buf, len, .. } = self;
        buf[cur].write(byte);
        *len = cur + 1;
    }

    /// Appends printable ASCII `value` with RFC 8941 string escaping (`"` and `\`).
    ///
    /// # Arguments
    ///
    /// - `&str` - Printable ASCII string slice.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn push_escaped_sf_string(&mut self, value: &str) {
        if !needs_sf_string_escape(value.as_bytes()) {
            self.push_str(value);
            return;
        }
        for byte in value.bytes() {
            if byte == ASCII_QUOTE_BYTE || byte == ASCII_BACKSLASH_BYTE {
                self.push_byte(ASCII_BACKSLASH_BYTE);
            }
            self.push_byte(byte);
        }
    }

    /// Borrows the serialized UTF-8 string slice without heap allocation when within `512` bytes.
    ///
    /// # Returns
    ///
    /// - `&str` - Completed RFC 9211 `Cache-Status` header value.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn as_str(&self) -> &str {
        let Self { buf, len, overflow } = self;
        if let Some(spilled) = overflow.as_deref() {
            return spilled;
        }
        // SAFETY: `buf[..*len]` contains exclusively valid UTF-8 bytes written via `push_str`/`push_byte`.
        unsafe {
            let bytes: &[u8] = slice::from_raw_parts(buf.as_ptr().cast::<u8>(), *len);
            from_utf8_unchecked(bytes)
        }
    }
}

/// Implements [`Debug`] for [`CacheStatusEngine`].
impl Debug for CacheStatusEngine {
    /// Formats a concise diagnostic summary of the compiled cache-status engine.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let Self { inner } = self;
        formatter
            .debug_struct(DEBUG_ENGINE_NAME)
            .field(
                DEBUG_FIELD_DEFAULT_HEADER,
                &inner.default_rule.frozen_default_header,
            )
            .field(DEBUG_FIELD_RULE_COUNT, &inner.path_rules.len())
            .field(
                DEBUG_FIELD_PRESERVE_UPSTREAM,
                &inner.default_rule.preserve_upstream,
            )
            .finish()
    }
}

/// Inherent compilation, matching, request/response processing, and telemetry methods for [`CacheStatusEngine`].
impl CacheStatusEngine {
    /// Validates and compiles a [`CacheStatusConfig`] into an immutable zero-allocation engine.
    ///
    /// # Arguments
    ///
    /// - `CacheStatusConfig` - Declarative configuration to validate and precompile.
    ///
    /// # Returns
    ///
    /// - `Result<Self, CacheStatusConfigError>` - Compiled thread-safe engine or validation error.
    pub fn compile(config: CacheStatusConfig) -> Result<Self, CacheStatusConfigError> {
        let quote_name: bool = config.get_quote_cache_name();
        let default_formatted_name: String =
            compile_cache_name(config.get_cache_name(), quote_name)?;
        validate_status_context(config.get_default_status())?;
        let mut default_buf: StackCacheStatusBuf = StackCacheStatusBuf::new();
        serialize_cache_status_entry(
            &default_formatted_name,
            config.get_default_status(),
            &mut default_buf,
        );
        let default_rule: CompiledCacheStatusRule = CompiledCacheStatusRule {
            prefix: String::new(),
            formatted_name: default_formatted_name.clone(),
            default_status: config.get_default_status().clone(),
            frozen_default_header: default_buf.as_str().to_owned(),
            enabled: true,
            preserve_upstream: config.get_preserve_upstream(),
            only_on_cacheable_status: config.get_only_on_cacheable_status(),
        };
        let mut compiled_rules: Vec<CompiledCacheStatusRule> =
            Vec::with_capacity(config.get_path_rules().len());
        for rule in config.get_path_rules() {
            let prefix: String = normalize_prefix(rule.get_prefix())?;
            let formatted_name: String = match rule.try_get_cache_name() {
                Some(custom) => compile_cache_name(custom, quote_name)?,
                None => default_formatted_name.clone(),
            };
            let rule_status: CacheStatusContext = rule
                .try_get_default_status()
                .clone()
                .unwrap_or_else(|| config.get_default_status().clone());
            validate_status_context(&rule_status)?;
            let mut rule_buf: StackCacheStatusBuf = StackCacheStatusBuf::new();
            serialize_cache_status_entry(&formatted_name, &rule_status, &mut rule_buf);
            compiled_rules.push(CompiledCacheStatusRule {
                prefix,
                formatted_name,
                default_status: rule_status,
                frozen_default_header: rule_buf.as_str().to_owned(),
                enabled: rule.get_enabled(),
                preserve_upstream: rule
                    .try_get_preserve_upstream()
                    .unwrap_or(config.get_preserve_upstream()),
                only_on_cacheable_status: rule
                    .try_get_only_on_cacheable_status()
                    .unwrap_or(config.get_only_on_cacheable_status()),
            });
        }
        compiled_rules.sort_by(|a: &CompiledCacheStatusRule, b: &CompiledCacheStatusRule| {
            b.prefix.len().cmp(&a.prefix.len())
        });
        let mut path_rule_min_len: usize = usize::MAX;
        let mut path_rule_has_root: bool = false;
        for rule in &compiled_rules {
            let bytes: &[u8] = rule.prefix.as_bytes();
            if bytes.len() <= 1 {
                path_rule_has_root = true;
                continue;
            }
            if bytes.len() < path_rule_min_len {
                path_rule_min_len = bytes.len();
            }
        }
        let mut path_rule_mask: [u64; 4] = [0u64; 4];
        for rule in &compiled_rules {
            let bytes: &[u8] = rule.prefix.as_bytes();
            if bytes.len() > 1 {
                let b: usize = path_filter_bit(bytes, path_rule_min_len);
                path_rule_mask[b >> 6] |= 1u64 << (b & 63);
            }
        }
        let telemetry: Box<[CacheStatusTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| CacheStatusTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(CacheStatusEngineInner {
                default_rule,
                path_rules: compiled_rules.into_boxed_slice(),
                path_rule_mask,
                path_rule_min_len,
                path_rule_has_root,
                auto_derive_from_headers: config.get_auto_derive_from_headers(),
                telemetry,
            }),
        })
    }

    /// Returns the precompiled frozen default `Cache-Status` header value.
    ///
    /// # Returns
    ///
    /// - `&str` - Frozen RFC 9211 header string for the default rule.
    #[must_use]
    pub fn default_header(&self) -> &str {
        let Self { inner } = self;
        inner.default_rule.frozen_default_header.as_str()
    }

    /// Selects the longest matching segment-bounded path rule or falls back to the default rule.
    ///
    /// # Arguments
    ///
    /// - `&str` - Request path.
    ///
    /// # Returns
    ///
    /// - `&CompiledCacheStatusRule` - Effective compiled rule.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn select_rule(&self, path: &str) -> &CompiledCacheStatusRule {
        let Self { inner } = self;
        let rules_len: usize = inner.path_rules.len();
        if rules_len == 0 {
            return &inner.default_rule;
        }
        if rules_len == 1 {
            let only: &CompiledCacheStatusRule = &inner.path_rules[0];
            if matches_segment_prefix(path, &only.prefix) {
                return only;
            }
            return &inner.default_rule;
        }
        if !inner.path_rule_has_root {
            let bytes: &[u8] = path.as_bytes();
            if bytes.len() < inner.path_rule_min_len {
                return &inner.default_rule;
            }
            let b: usize = path_filter_bit(bytes, inner.path_rule_min_len);
            if (inner.path_rule_mask[b >> 6] & (1u64 << (b & 63))) == 0 {
                return &inner.default_rule;
            }
        }
        for rule in inner.path_rules.iter() {
            if matches_segment_prefix(path, &rule.prefix) {
                return rule;
            }
        }
        &inner.default_rule
    }

    /// Initializes or resets the per-request [`CacheStatusContext`] slot on `ctx` in zero-future sync mode.
    ///
    /// Reuses an already-allocated keep-alive context attribute slot in place with a single map lookup.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when request processing recorded telemetry and ensured context readiness.
    pub fn process_request(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        let stripe: &CacheStatusTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if attrs.is_empty() {
            return true;
        }
        let slot_opt: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
            attrs
                .iter_mut()
                .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                    k.as_str() == CACHE_STATUS_ATTR_MAP_KEY
                })
                .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
        } else {
            attrs.get_mut(CACHE_STATUS_ATTR_MAP_KEY)
        };
        let Some(slot) = slot_opt else {
            return true;
        };
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<CacheStatusContext>()
        {
            if existing.get_recorded() {
                existing.reset_in_place();
            }
            return true;
        }
        if slot
            .downcast_ref::<CacheStatusContext>()
            .is_some_and(CacheStatusContext::get_recorded)
        {
            *slot = Arc::new(CacheStatusContext::default());
        }
        true
    }

    /// Serializes and injects the RFC 9211 `Cache-Status` response header onto `ctx`.
    ///
    /// Uses the pre-baked frozen default header when no explicit status, header derivation, or
    /// upstream `Cache-Status` header requires dynamic serialization, and uses the 512-byte stack
    /// `MaybeUninit` serializer otherwise.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `Cache-Status` was written, or `false` when skipped.
    pub fn apply_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        let stripe: &CacheStatusTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        let path: &str = ctx.get_request().get_path().as_str();
        let rule: &CompiledCacheStatusRule = self.select_rule(path);
        if !rule.enabled {
            stripe.skipped_status.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let status_code: usize = ctx.get_response().get_status_code();
        if rule.only_on_cacheable_status && !is_cacheable_status(status_code) {
            stripe.skipped_status.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let explicit_recorded: bool = find_cache_status_ref(ctx.get_attributes())
            .is_some_and(|s: &CacheStatusContext| s.get_recorded());
        let headers_empty: bool = ctx.get_response().get_headers().is_empty();
        if headers_empty && !explicit_recorded {
            let headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
            let mut list: VecDeque<String> = VecDeque::with_capacity(1);
            list.push_back(rule.frozen_default_header.clone());
            let _: Option<VecDeque<String>> = headers.insert(CACHE_STATUS_HEADER.to_owned(), list);
            let is_hit: bool = rule.default_status.get_hit();
            let is_fwd: bool = rule.default_status.try_get_fwd().is_some();
            if is_hit && !is_fwd {
                stripe
                    .fast_path_hit_injected
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                stripe.headers_injected.fetch_add(1, Ordering::Relaxed);
                stripe.fast_path_hits.fetch_add(1, Ordering::Relaxed);
                if is_hit {
                    stripe.hits_recorded.fetch_add(1, Ordering::Relaxed);
                }
                if is_fwd {
                    stripe.forwards_recorded.fetch_add(1, Ordering::Relaxed);
                }
            }
            return true;
        }
        let mut single_upstream_buf: [MaybeUninit<u8>; 128] =
            [const { MaybeUninit::uninit() }; 128];
        let mut single_upstream_len: usize = 0;
        let mut has_multi_upstream: bool = false;
        let mut has_upstream: bool = false;
        let mut derived_status: Option<CacheStatusContext> = None;
        if !headers_empty {
            let want_derive: bool = !explicit_recorded && inner.auto_derive_from_headers;
            let want_upstream: bool = rule.preserve_upstream;
            if want_derive || want_upstream {
                let mut x_cache_raw: Option<&str> = None;
                let mut age_raw: Option<&str> = None;
                let mut cc_raw: Option<&str> = None;
                for (name, vals) in ctx.get_response().get_headers().iter() {
                    let Some(first) = vals.front().map(String::as_str) else {
                        continue;
                    };
                    match name.len() {
                        3 if want_derive
                            && age_raw.is_none()
                            && name.eq_ignore_ascii_case(AGE_HEADER) =>
                        {
                            age_raw = Some(first);
                        }
                        7 if want_derive
                            && x_cache_raw.is_none()
                            && name.eq_ignore_ascii_case(X_CACHE_HEADER) =>
                        {
                            x_cache_raw = Some(first);
                        }
                        12 if want_upstream
                            && (name.as_str() == CACHE_STATUS_HEADER
                                || name.eq_ignore_ascii_case(CACHE_STATUS_HEADER)) =>
                        {
                            if !has_upstream && vals.len() == 1 {
                                let trimmed: &str = first.trim();
                                if !trimmed.is_empty() {
                                    has_upstream = true;
                                    let tb: &[u8] = trimmed.as_bytes();
                                    if tb.len() <= 128 {
                                        // SAFETY: `tb.len() <= 128`, non-overlapping valid UTF-8.
                                        unsafe {
                                            ptr::copy_nonoverlapping(
                                                tb.as_ptr(),
                                                single_upstream_buf.as_mut_ptr().cast::<u8>(),
                                                tb.len(),
                                            );
                                        }
                                        single_upstream_len = tb.len();
                                    } else {
                                        has_multi_upstream = true;
                                    }
                                }
                            } else {
                                for v in vals {
                                    if !v.trim().is_empty() {
                                        has_upstream = true;
                                        has_multi_upstream = true;
                                        break;
                                    }
                                }
                            }
                        }
                        13 if want_derive
                            && cc_raw.is_none()
                            && name.eq_ignore_ascii_case(CACHE_CONTROL_HEADER) =>
                        {
                            cc_raw = Some(first);
                        }
                        _ => {}
                    }
                }
                if want_derive && (x_cache_raw.is_some() || age_raw.is_some() || cc_raw.is_some()) {
                    derived_status = derive_status_from_extracted(x_cache_raw, age_raw, cc_raw);
                }
            }
        }
        if !explicit_recorded && derived_status.is_none() && !has_upstream {
            let resp_headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
            if rule.preserve_upstream {
                let mut list: VecDeque<String> = VecDeque::with_capacity(1);
                list.push_back(rule.frozen_default_header.clone());
                let _: Option<VecDeque<String>> =
                    resp_headers.insert(CACHE_STATUS_HEADER.to_owned(), list);
            } else {
                set_response_header_single(
                    ctx.get_mut_response(),
                    CACHE_STATUS_HEADER,
                    &rule.frozen_default_header,
                );
            }
            let is_hit: bool = rule.default_status.get_hit();
            let is_fwd: bool = rule.default_status.try_get_fwd().is_some();
            if is_hit && !is_fwd {
                stripe
                    .fast_path_hit_injected
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                stripe.headers_injected.fetch_add(1, Ordering::Relaxed);
                stripe.fast_path_hits.fetch_add(1, Ordering::Relaxed);
                if is_hit {
                    stripe.hits_recorded.fetch_add(1, Ordering::Relaxed);
                }
                if is_fwd {
                    stripe.forwards_recorded.fetch_add(1, Ordering::Relaxed);
                }
            }
            return true;
        }
        if has_upstream && !has_multi_upstream && !explicit_recorded && derived_status.is_none() {
            let mut appended_in_place: bool = false;
            let headers_mut: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
            if headers_mut.capacity() <= SMALL_MAP_SCAN_LIMIT {
                for (name, vals) in headers_mut.iter_mut() {
                    if name.as_str() == CACHE_STATUS_HEADER {
                        let first: &mut String = &mut vals[0];
                        let trimmed_len: usize = first.trim().len();
                        if trimmed_len == first.len() {
                            first.reserve(LIST_MEMBER_SEP.len() + rule.frozen_default_header.len());
                            first.push_str(LIST_MEMBER_SEP);
                            first.push_str(&rule.frozen_default_header);
                            appended_in_place = true;
                        }
                        break;
                    }
                }
            }
            if appended_in_place {
                let is_hit: bool = rule.default_status.get_hit();
                let is_fwd: bool = rule.default_status.try_get_fwd().is_some();
                if is_hit && !is_fwd {
                    stripe.upstream_hit_injected.fetch_add(1, Ordering::Relaxed);
                } else {
                    stripe.upstream_preserved.fetch_add(1, Ordering::Relaxed);
                    stripe.headers_injected.fetch_add(1, Ordering::Relaxed);
                    if is_hit {
                        stripe.hits_recorded.fetch_add(1, Ordering::Relaxed);
                    }
                    if is_fwd {
                        stripe.forwards_recorded.fetch_add(1, Ordering::Relaxed);
                    }
                }
                return true;
            }
        }
        let mut stack_buf: StackCacheStatusBuf = StackCacheStatusBuf::new();
        if has_upstream {
            if !has_multi_upstream {
                // SAFETY: `single_upstream_buf[..single_upstream_len]` holds valid UTF-8 copied above.
                let up_slice: &str = unsafe {
                    from_utf8_unchecked(slice::from_raw_parts(
                        single_upstream_buf.as_ptr().cast::<u8>(),
                        single_upstream_len,
                    ))
                };
                stack_buf.push_str(up_slice);
            } else {
                let _: bool =
                    write_upstream_cache_status(ctx.get_response().get_headers(), &mut stack_buf);
            }
            stack_buf.push_str(LIST_MEMBER_SEP);
        }
        let mut used_derived: bool = false;
        let (is_hit, is_fwd): (bool, bool) = if let Some(explicit) =
            find_cache_status_ref(ctx.get_attributes())
                .filter(|s: &&CacheStatusContext| s.get_recorded())
        {
            serialize_cache_status_entry(&rule.formatted_name, explicit, &mut stack_buf);
            (explicit.get_hit(), explicit.try_get_fwd().is_some())
        } else if let Some(ref derived) = derived_status {
            used_derived = true;
            serialize_cache_status_entry(&rule.formatted_name, derived, &mut stack_buf);
            (derived.get_hit(), derived.try_get_fwd().is_some())
        } else {
            stack_buf.push_str(&rule.frozen_default_header);
            (
                rule.default_status.get_hit(),
                rule.default_status.try_get_fwd().is_some(),
            )
        };
        if headers_empty || (!has_upstream && rule.preserve_upstream) {
            let headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
            let mut list: VecDeque<String> = VecDeque::with_capacity(1);
            list.push_back(stack_buf.as_str().to_owned());
            let _: Option<VecDeque<String>> = headers.insert(CACHE_STATUS_HEADER.to_owned(), list);
        } else {
            set_response_header_single(
                ctx.get_mut_response(),
                CACHE_STATUS_HEADER,
                stack_buf.as_str(),
            );
        }
        if is_hit && !is_fwd && !has_upstream && used_derived {
            stripe.derived_hit_injected.fetch_add(1, Ordering::Relaxed);
        } else if is_hit && !is_fwd && has_upstream && !used_derived {
            stripe.upstream_hit_injected.fetch_add(1, Ordering::Relaxed);
        } else {
            if has_upstream {
                stripe.upstream_preserved.fetch_add(1, Ordering::Relaxed);
            }
            if used_derived {
                stripe.auto_derived.fetch_add(1, Ordering::Relaxed);
            }
            if is_hit && !is_fwd {
                stripe.injected_hits.fetch_add(1, Ordering::Relaxed);
            } else {
                stripe.headers_injected.fetch_add(1, Ordering::Relaxed);
                if is_hit {
                    stripe.hits_recorded.fetch_add(1, Ordering::Relaxed);
                }
                if is_fwd {
                    stripe.forwards_recorded.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        true
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 cache-line-aligned atomic stripes.
    ///
    /// # Returns
    ///
    /// - `CacheStatusMetricsSnapshot` - Summed counters across all worker stripes.
    #[must_use]
    pub fn metrics(&self) -> CacheStatusMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: CacheStatusMetricsSnapshot = CacheStatusMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            let fast_hit_inj: u64 = stripe.fast_path_hit_injected.load(Ordering::Relaxed);
            let inj_hits: u64 = stripe.injected_hits.load(Ordering::Relaxed);
            let up_hit_inj: u64 = stripe.upstream_hit_injected.load(Ordering::Relaxed);
            let der_hit_inj: u64 = stripe.derived_hit_injected.load(Ordering::Relaxed);
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.headers_injected += stripe.headers_injected.load(Ordering::Relaxed)
                + fast_hit_inj
                + inj_hits
                + up_hit_inj
                + der_hit_inj;
            snap.fast_path_hits += stripe.fast_path_hits.load(Ordering::Relaxed) + fast_hit_inj;
            snap.hits_recorded += stripe.hits_recorded.load(Ordering::Relaxed)
                + fast_hit_inj
                + inj_hits
                + up_hit_inj
                + der_hit_inj;
            snap.forwards_recorded += stripe.forwards_recorded.load(Ordering::Relaxed);
            snap.auto_derived += stripe.auto_derived.load(Ordering::Relaxed) + der_hit_inj;
            snap.upstream_preserved +=
                stripe.upstream_preserved.load(Ordering::Relaxed) + up_hit_inj;
            snap.skipped_status += stripe.skipped_status.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Process-wide lifecycle controller and ergonomic per-request status recorders for [`CacheStatusPlugin`].
impl CacheStatusPlugin {
    /// Compiles and installs the process-wide [`CacheStatusEngine`] used by the middleware hooks.
    ///
    /// # Arguments
    ///
    /// - `CacheStatusConfig` - Declarative configuration to compile and install.
    ///
    /// # Returns
    ///
    /// - `Result<CacheStatusEngine, CacheStatusConfigError>` - Installed engine handle or error.
    pub fn init(config: CacheStatusConfig) -> Result<CacheStatusEngine, CacheStatusConfigError> {
        let engine: CacheStatusEngine = CacheStatusEngine::compile(config)?;
        GLOBAL_CACHE_STATUS_ENGINE
            .set(engine.clone())
            .map_err(|_: CacheStatusEngine| CacheStatusConfigError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a clone of the globally installed [`CacheStatusEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<CacheStatusEngine>` - Active engine handle or `None` when uninitialized.
    #[inline(always)]
    #[must_use]
    pub fn engine() -> Option<CacheStatusEngine> {
        GLOBAL_CACHE_STATUS_ENGINE.get().cloned()
    }

    /// Returns the aggregated telemetry snapshot for the global engine, or zeros when uninitialized.
    ///
    /// # Returns
    ///
    /// - `CacheStatusMetricsSnapshot` - Aggregated telemetry counters.
    #[must_use]
    pub fn metrics() -> CacheStatusMetricsSnapshot {
        GLOBAL_CACHE_STATUS_ENGINE
            .get()
            .map(CacheStatusEngine::metrics)
            .unwrap_or_default()
    }

    /// Retrieves the current per-request [`CacheStatusContext`] attached to `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<CacheStatusContext>` - Cloned context or `None`.
    #[inline(always)]
    #[must_use]
    pub fn context(ctx: &Context) -> Option<CacheStatusContext> {
        find_cache_status_ref(ctx.get_attributes()).cloned()
    }

    /// Stores a complete [`CacheStatusContext`] on `ctx` marked as explicitly recorded.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `CacheStatusContext` - Status entry to record.
    pub fn record_status(ctx: &mut Context, mut status: CacheStatusContext) {
        status.set_recorded(true);
        mutate_cache_status_slot(ctx, &mut |slot: &mut CacheStatusContext| {
            *slot = take(&mut status);
        });
    }

    /// Records a cache hit (`; hit`) with optional remaining TTL in seconds on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `Option<i64>` - Optional remaining TTL in seconds.
    #[inline]
    pub fn record_hit(ctx: &mut Context, ttl: Option<i64>) {
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        let existing_opt: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
            None
        } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
            attrs
                .iter_mut()
                .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                    k.as_str() == CACHE_STATUS_ATTR_MAP_KEY
                })
                .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
        } else {
            attrs.get_mut(CACHE_STATUS_ATTR_MAP_KEY)
        };
        if let Some(slot) = existing_opt {
            if let Some(any_mut) = Arc::get_mut(slot)
                && let Some(existing) = any_mut.downcast_mut::<CacheStatusContext>()
            {
                existing.reset_in_place();
                existing.set_recorded(true);
                existing.set_hit(true);
                existing.set_ttl(ttl);
                return;
            }
            let mut next: CacheStatusContext = CacheStatusContext::hit();
            next.set_recorded(true);
            next.set_ttl(ttl);
            *slot = Arc::new(next);
            return;
        }
        let mut fresh: CacheStatusContext = CacheStatusContext::hit();
        fresh.set_recorded(true);
        fresh.set_ttl(ttl);
        let _: Option<ArcAnySendSync> =
            attrs.insert(CACHE_STATUS_ATTR_MAP_KEY.to_owned(), Arc::new(fresh));
    }

    /// Records a forwarded request (`; fwd=<reason>`) with optional upstream status and storage flag.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `CacheForwardReason` - Standardized RFC 9211 forward reason.
    /// - `Option<u16>` - Optional HTTP status code returned by the next hop.
    /// - `bool` - Whether the cache stored the forwarded response.
    pub fn record_forward(
        ctx: &mut Context,
        reason: CacheForwardReason,
        fwd_status: Option<u16>,
        stored: bool,
    ) {
        mutate_cache_status_slot(ctx, &mut |slot: &mut CacheStatusContext| {
            slot.reset_in_place();
            slot.set_recorded(true);
            slot.set_fwd(Some(reason));
            slot.set_fwd_status(fwd_status);
            slot.set_stored(stored);
        });
    }

    /// Updates the cache key (`; key="<str>"`) on the current request's [`CacheStatusContext`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `impl Into<String>` - Opaque cache key string.
    pub fn set_key(ctx: &mut Context, key: impl Into<String>) {
        let mut key_str: String = key.into();
        mutate_cache_status_slot(ctx, &mut |slot: &mut CacheStatusContext| {
            slot.set_recorded(true);
            slot.set_key(Some(take(&mut key_str)));
        });
    }

    /// Updates the diagnostic detail (`; detail="<str>"`) on the current request's [`CacheStatusContext`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `impl Into<String>` - Implementation-specific diagnostic detail.
    pub fn set_detail(ctx: &mut Context, detail: impl Into<String>) {
        let mut detail_str: String = detail.into();
        mutate_cache_status_slot(ctx, &mut |slot: &mut CacheStatusContext| {
            slot.set_recorded(true);
            slot.set_detail(Some(take(&mut detail_str)));
        });
    }

    /// Marks the request's [`CacheStatusContext`] as request-collapsed (`; collapsed`).
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `bool` - Whether request collapsing occurred.
    pub fn set_collapsed(ctx: &mut Context, collapsed: bool) {
        mutate_cache_status_slot(ctx, &mut |slot: &mut CacheStatusContext| {
            slot.set_recorded(true);
            slot.set_collapsed(collapsed);
        });
    }
}

/// Implements [`ServerHook`] for [`CacheStatusRequestHook`] (`#[request_middleware(-121)]`).
impl ServerHook for CacheStatusRequestHook {
    /// Constructs the request hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous fast path initializing or resetting the per-request [`CacheStatusContext`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_CACHE_STATUS_ENGINE.get() {
            let _: bool = engine.process_request(ctx);
        }
        Some(Status::Continue)
    }

    /// Fallback async entry point delegating to [`CacheStatusEngine::process_request`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = GLOBAL_CACHE_STATUS_ENGINE.get() {
            let _: bool = engine.process_request(ctx);
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`CacheStatusResponseHook`] (`#[response_middleware(-40)]`).
impl ServerHook for CacheStatusResponseHook {
    /// Constructs the response hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous fast path emitting the RFC 9211 `Cache-Status` response header.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_CACHE_STATUS_ENGINE.get() {
            let _: bool = engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Fallback async entry point delegating to [`CacheStatusEngine::apply_response`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = GLOBAL_CACHE_STATUS_ENGINE.get() {
            let _: bool = engine.apply_response(ctx);
        }
        Status::Continue
    }
}
