use super::*;

/// Human-readable display formatting for [`WsRateLimitError`].
impl Display for WsRateLimitError {
    /// Formats `self` as a concise diagnostic error string.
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
            Self::InvalidPathRule(v) => write!(f, "{ERR_INVALID_PATH}{v}"),
            Self::InvalidHeaderName(v) => write!(f, "{ERR_INVALID_HEADER_NAME}{v}"),
            Self::InvalidHeaderValue(v) => write!(f, "{ERR_INVALID_HEADER_VALUE}{v}"),
            Self::InvalidTrustedProxyCidr(v) => write!(f, "{ERR_INVALID_CIDR}{v}"),
            Self::InvalidOrigin(v) => write!(f, "{ERR_INVALID_ORIGIN}{v}"),
            Self::InvalidLimit => f.write_str(ERR_INVALID_LIMIT),
            Self::InvalidWindowBits => f.write_str(ERR_INVALID_WINDOW_BITS),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INIT),
        }
    }
}

/// Standard error trait marker for [`WsRateLimitError`].
impl Error for WsRateLimitError {}

/// Default construction for [`WsRateShard`].
impl Default for WsRateShard {
    /// Initializes 32 zeroed lock-free WebSocket rate-limit slots.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty shard.
    fn default() -> Self {
        Self {
            slots: from_fn(|_: usize| WsKeySlot::default()),
        }
    }
}

/// Diagnostic label mapping for [`WsRateLimitDecision`].
impl WsRateLimitDecision {
    /// Returns the static ASCII diagnostic action label emitted in `X-WS-RateLimit-Action`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `monitor_only` audit mode was active.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical lowercase ASCII diagnostic action label.
    #[must_use]
    #[inline]
    pub fn action_label(self, monitor_only: bool) -> &'static str {
        if monitor_only
            && matches!(
                self,
                Self::MonitorObserved
                    | Self::RejectBadUpgrade
                    | Self::RejectCompressionBomb
                    | Self::RejectOriginForbidden
                    | Self::RejectHandshakeRateExceeded
                    | Self::RejectConnectionLimitExceeded
                    | Self::RejectGlobalConnectionLimitExceeded
            )
        {
            return ACTION_MONITORED;
        }
        match self {
            Self::NotWebSocket => ACTION_NOT_WEBSOCKET,
            Self::AllowDisabled => ACTION_DISABLED,
            Self::AllowExcluded => ACTION_EXCLUDED,
            Self::AllowAdmitted => ACTION_ALLOWED,
            Self::MonitorObserved => ACTION_MONITORED,
            Self::RejectBadUpgrade | Self::RejectCompressionBomb => ACTION_BAD_UPGRADE,
            Self::RejectOriginForbidden => ACTION_ORIGIN_FORBIDDEN,
            Self::RejectHandshakeRateExceeded => ACTION_RATE_LIMITED,
            Self::RejectConnectionLimitExceeded | Self::RejectGlobalConnectionLimitExceeded => {
                ACTION_CONN_LIMITED
            }
        }
    }
}

/// Builder methods for [`WsPathRule`].
impl WsPathRule {
    /// Constructs a per-prefix WebSocket quota override initialized from default limits.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Segment-bounded normalized path prefix (for example `"/ws/chat"`).
    /// - `usize` - Maximum concurrent WebSocket connections per key.
    /// - `u64` - Sustained handshakes per second per key.
    /// - `u64` - Handshake burst allowance per key.
    ///
    /// # Returns
    ///
    /// - `Self` - Path quota override rule.
    #[must_use]
    pub fn new(
        prefix: impl Into<String>,
        max_connections_per_key: usize,
        handshakes_per_sec: u64,
        handshake_burst: u64,
    ) -> Self {
        Self {
            prefix: prefix.into(),
            max_connections_per_key,
            handshakes_per_sec,
            handshake_burst,
            messages_per_sec: DEFAULT_MESSAGES_PER_SEC,
            message_burst: DEFAULT_MESSAGE_BURST,
            bytes_per_sec: DEFAULT_BYTES_PER_SEC,
            byte_burst: DEFAULT_BYTE_BURST,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        }
    }

    /// Configures per-key message rate and burst limits for this path rule.
    ///
    /// # Arguments
    ///
    /// - `u64` - Sustained messages per second per key.
    /// - `u64` - Message burst capacity per key.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[must_use]
    pub fn with_message_rate(mut self, messages_per_sec: u64, message_burst: u64) -> Self {
        let _: &mut Self = self.set_messages_per_sec(messages_per_sec);
        let _: &mut Self = self.set_message_burst(message_burst);
        self
    }

    /// Configures per-key payload byte bandwidth and burst limits for this path rule.
    ///
    /// # Arguments
    ///
    /// - `u64` - Sustained payload bytes per second per key.
    /// - `u64` - Byte burst capacity per key.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[must_use]
    pub fn with_bandwidth_rate(mut self, bytes_per_sec: u64, byte_burst: u64) -> Self {
        let _: &mut Self = self.set_bytes_per_sec(bytes_per_sec);
        let _: &mut Self = self.set_byte_burst(byte_burst);
        self
    }

    /// Configures maximum single-frame payload bytes for this path rule.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum payload bytes per WebSocket frame.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[must_use]
    pub fn with_max_frame_bytes(mut self, max_frame_bytes: usize) -> Self {
        let _: &mut Self = self.set_max_frame_bytes(max_frame_bytes);
        self
    }
}

/// Default construction for [`WsRateLimitConfig`].
impl Default for WsRateLimitConfig {
    /// Constructs the default enterprise WebSocket rate-limit configuration (`StrictChat` defaults).
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self::strict_chat()
    }
}

/// Enterprise presets and fluent builders for [`WsRateLimitConfig`].
impl WsRateLimitConfig {
    /// Builds a [`WsRateLimitConfig`] from one of the five built-in enterprise [`WsRateLimitPreset`] profiles.
    ///
    /// # Arguments
    ///
    /// - `WsRateLimitPreset` - Target enterprise preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Preset configuration.
    #[must_use]
    pub fn from_preset(preset: WsRateLimitPreset) -> Self {
        match preset {
            WsRateLimitPreset::StrictChat => Self::strict_chat(),
            WsRateLimitPreset::RealtimeTrading => Self::realtime_trading(),
            WsRateLimitPreset::PublicFanout => Self::public_fanout(),
            WsRateLimitPreset::MultiTenantWs => Self::multi_tenant_ws(),
            WsRateLimitPreset::MonitorAudit => Self::monitor_audit(),
        }
    }

    /// Enterprise preset for interactive chat/messaging servers (`16` conns/IP, `5` hs/s, `30` msg/s, `16 KiB` frames).
    ///
    /// # Returns
    ///
    /// - `Self` - Strict chat configuration.
    #[must_use]
    pub fn strict_chat() -> Self {
        Self {
            enabled: true,
            key_source: WsKeySource::ClientIp,
            tenant_header: DEFAULT_TENANT_HEADER.to_owned(),
            trusted_proxy_cidrs: Vec::new(),
            max_connections_per_key: 16,
            max_total_connections: DEFAULT_MAX_TOTAL_CONNECTIONS,
            handshakes_per_sec: 5,
            handshake_burst: 10,
            messages_per_sec: 30,
            message_burst: 60,
            bytes_per_sec: 262_144,
            byte_burst: 524_288,
            max_frame_bytes: 16_384,
            block_compression_extensions: false,
            max_extensions_len: DEFAULT_MAX_EXTENSIONS_LEN,
            max_extension_count: DEFAULT_MAX_EXTENSION_COUNT,
            min_deflate_window_bits: DEFAULT_MIN_WINDOW_BITS,
            strict_upgrade_validation: true,
            allowed_origins: Vec::new(),
            require_origin_header: true,
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            path_rules: Vec::new(),
            monitor_only: false,
            emit_headers: true,
            emit_action_header: true,
            reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
            rate_limit_body: DEFAULT_RATE_LIMIT_BODY.to_owned(),
            connection_limit_body: DEFAULT_CONN_LIMIT_BODY.to_owned(),
            origin_reject_body: DEFAULT_ORIGIN_REJECT_BODY.to_owned(),
            bad_upgrade_body: DEFAULT_BAD_UPGRADE_BODY.to_owned(),
        }
    }

    /// Enterprise preset for low-latency real-time trading feeds (high msg/s, compression disabled for zero jitter).
    ///
    /// # Returns
    ///
    /// - `Self` - Real-time trading configuration.
    #[must_use]
    pub fn realtime_trading() -> Self {
        let mut cfg: Self = Self::strict_chat();
        let _: &mut Self = cfg.set_max_connections_per_key(64);
        let _: &mut Self = cfg.set_handshakes_per_sec(50);
        let _: &mut Self = cfg.set_handshake_burst(100);
        let _: &mut Self = cfg.set_messages_per_sec(1_000);
        let _: &mut Self = cfg.set_message_burst(2_000);
        let _: &mut Self = cfg.set_bytes_per_sec(16_777_216);
        let _: &mut Self = cfg.set_byte_burst(33_554_432);
        let _: &mut Self = cfg.set_max_frame_bytes(8_192);
        let _: &mut Self = cfg.set_block_compression_extensions(true);
        cfg
    }

    /// Enterprise preset for high-fanout public streaming gateways (`128` conns/IP, tight client frame budget).
    ///
    /// # Returns
    ///
    /// - `Self` - Public fanout configuration.
    #[must_use]
    pub fn public_fanout() -> Self {
        let mut cfg: Self = Self::strict_chat();
        let _: &mut Self = cfg.set_max_connections_per_key(128);
        let _: &mut Self = cfg.set_handshakes_per_sec(25);
        let _: &mut Self = cfg.set_handshake_burst(50);
        let _: &mut Self = cfg.set_messages_per_sec(20);
        let _: &mut Self = cfg.set_message_burst(40);
        let _: &mut Self = cfg.set_bytes_per_sec(131_072);
        let _: &mut Self = cfg.set_byte_burst(262_144);
        let _: &mut Self = cfg.set_max_frame_bytes(32_768);
        cfg
    }

    /// Enterprise preset for multi-tenant SaaS WebSocket gateways keyed by `x-tenant-id`.
    ///
    /// # Returns
    ///
    /// - `Self` - Multi-tenant WebSocket configuration.
    #[must_use]
    pub fn multi_tenant_ws() -> Self {
        let mut cfg: Self = Self::strict_chat();
        let _: &mut Self = cfg.set_key_source(WsKeySource::TenantHeader);
        let _: &mut Self = cfg.set_max_connections_per_key(256);
        let _: &mut Self = cfg.set_handshakes_per_sec(100);
        let _: &mut Self = cfg.set_handshake_burst(200);
        let _: &mut Self = cfg.set_messages_per_sec(500);
        let _: &mut Self = cfg.set_message_burst(1_000);
        let _: &mut Self = cfg.set_bytes_per_sec(4_194_304);
        let _: &mut Self = cfg.set_byte_burst(8_388_608);
        let _: &mut Self = cfg.set_max_frame_bytes(DEFAULT_MAX_FRAME_BYTES);
        cfg
    }

    /// Enterprise preset for non-blocking dry-run rollout evaluating all checks without rejecting traffic.
    ///
    /// # Returns
    ///
    /// - `Self` - Monitor-audit configuration.
    #[must_use]
    pub fn monitor_audit() -> Self {
        let mut cfg: Self = Self::strict_chat();
        let _: &mut Self = cfg.set_monitor_only(true);
        cfg
    }

    /// Appends a trusted-proxy CIDR (`"10.0.0.0/8"`, `"127.0.0.1"`, `"fc00::/7"`) for DIR-16 IP peeling.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Trusted-proxy CIDR rule.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference to `self`.
    pub fn add_trusted_proxy_cidr(&mut self, cidr: impl Into<String>) -> &mut Self {
        self.get_mut_trusted_proxy_cidrs().push(cidr.into());
        self
    }

    /// Appends an exact or wildcard (`*.example.com`) allowed origin entry.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Origin pattern.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference to `self`.
    pub fn add_allowed_origin(&mut self, origin: impl Into<String>) -> &mut Self {
        self.get_mut_allowed_origins().push(origin.into());
        self
    }

    /// Appends an exact path excluded from WebSocket rate limiting.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Exact normalized path.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference to `self`.
    pub fn add_excluded_path(&mut self, path: impl Into<String>) -> &mut Self {
        self.get_mut_excluded_paths().push(path.into());
        self
    }

    /// Appends a segment-bounded path prefix excluded from WebSocket rate limiting.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Segment-bounded prefix.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference to `self`.
    pub fn add_excluded_prefix(&mut self, prefix: impl Into<String>) -> &mut Self {
        self.get_mut_excluded_prefixes().push(prefix.into());
        self
    }

    /// Appends a per-prefix WebSocket quota override rule.
    ///
    /// # Arguments
    ///
    /// - `WsPathRule` - Path quota override.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference to `self`.
    pub fn add_path_rule(&mut self, rule: WsPathRule) -> &mut Self {
        self.get_mut_path_rules().push(rule);
        self
    }
}

/// Zero-allocation stack writer implementation for [`KeyStackCursor`].
impl Write for KeyStackCursor<'_> {
    /// Copies `s` bytes into the remaining capacity of `self.dst`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Text fragment to append.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Always `Ok(())`.
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let Self { dst, len } = self;
        let bytes: &[u8] = s.as_bytes();
        let avail: usize = KEY_STACK_CAP.saturating_sub(*len);
        let copy_len: usize = bytes.len().min(avail);
        let mut i: usize = 0;
        while i < copy_len {
            dst[*len + i].write(bytes[i]);
            i += 1;
        }
        *len += copy_len;
        Ok(())
    }
}

/// Concise debug formatting for [`WsConnectionGuardInner`].
impl Debug for WsConnectionGuardInner {
    /// Formats key guard metadata without dumping engine internals.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct(DEBUG_GUARD_NAME)
            .field(DEBUG_FIELD_SHARD_IDX, &self.shard_idx)
            .field(DEBUG_FIELD_SLOT_IDX, &self.slot_idx)
            .field(DEBUG_FIELD_KEY_HASH, &self.key_hash)
            .field(DEBUG_FIELD_RULE_IDX, &self.rule_idx)
            .field(DEBUG_FIELD_RELEASED, &self.released.load(Ordering::Relaxed))
            .finish()
    }
}

/// Single-release RAII lifecycle for [`WsConnectionGuardInner`].
impl WsConnectionGuardInner {
    /// Releases the held per-key and global WebSocket connection slot exactly once.
    #[inline]
    pub(crate) fn release_once(&self) {
        let Self {
            engine,
            shard_idx,
            slot_idx,
            released,
            ..
        } = self;
        if released.swap(true, Ordering::AcqRel) {
            return;
        }
        let slot: &WsKeySlot = &engine.shards[*shard_idx].slots[*slot_idx];
        cas_dec_saturating(&slot.active_conns);
        cas_dec_saturating(&engine.total_active_conns.count);
        engine.telemetry[current_telemetry_stripe_index()]
            .connections_released
            .fetch_add(1, Ordering::Relaxed);
    }
}

/// Guarantees automatic connection slot release when the final [`WsConnectionGuard`] drops.
impl Drop for WsConnectionGuardInner {
    /// Releases the held connection slot if not explicitly released earlier.
    #[inline]
    fn drop(&mut self) {
        let Self { released, .. } = self;
        if !*released.get_mut() {
            self.release_once();
        }
    }
}

/// Public RAII connection control and frame/bandwidth quota helpers on [`WsConnectionGuard`].
impl WsConnectionGuard {
    /// Explicitly releases the active WebSocket connection slot immediately (idempotent).
    #[inline(always)]
    pub fn release(&self) {
        let Self { inner } = self;
        inner.release_once();
    }

    /// Reports whether this connection guard has already been released.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when already released.
    #[must_use]
    #[inline(always)]
    pub fn is_released(&self) -> bool {
        let Self { inner } = self;
        inner.released.load(Ordering::Acquire)
    }

    /// Returns the non-zero 64-bit `XxHash3_64` bucket key digest bound to this connection.
    ///
    /// # Returns
    ///
    /// - `u64` - Bucket key hash.
    #[must_use]
    #[inline(always)]
    pub fn key_hash(&self) -> u64 {
        let Self { inner } = self;
        inner.key_hash
    }

    /// Returns the active rule scope index bound to this connection (`0` default, `1..` path rule).
    ///
    /// # Returns
    ///
    /// - `usize` - Rule scope index.
    #[must_use]
    #[inline(always)]
    pub fn rule_index(&self) -> usize {
        let Self { inner } = self;
        inner.rule_idx
    }

    /// Enforces per-frame payload-size, message-rate, and byte-bandwidth quotas at timestamp `now_ns`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Payload byte length of the incoming or outgoing WebSocket frame.
    /// - `u64` - Monotonic timestamp in nanoseconds.
    ///
    /// # Returns
    ///
    /// - `WsFrameDecision` - Frame admission or quota rejection decision.
    #[must_use]
    #[inline]
    pub fn check_frame_at(&self, payload_bytes: usize, now_ns: u64) -> WsFrameDecision {
        let Self { inner } = self;
        inner
            .engine
            .check_frame_inner(inner.key_hash, inner.rule_idx, payload_bytes, now_ns)
    }

    /// Enforces per-frame payload-size, message-rate, and byte-bandwidth quotas using the live monotonic clock.
    ///
    /// # Arguments
    ///
    /// - `usize` - Payload byte length of the WebSocket frame.
    ///
    /// # Returns
    ///
    /// - `WsFrameDecision` - Frame admission or quota rejection decision.
    #[must_use]
    #[inline]
    pub fn check_frame(&self, payload_bytes: usize) -> WsFrameDecision {
        self.check_frame_at(payload_bytes, monotonic_now_ns())
    }
}

/// Concise debug formatting for [`WsRateLimitEngine`].
impl Debug for WsRateLimitEngine {
    /// Formats key engine configuration flags without dumping shard arrays.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let Self { inner } = self;
        f.debug_struct(DEBUG_ENGINE_NAME)
            .field(DEBUG_FIELD_ENABLED, &inner.enabled)
            .field(DEBUG_FIELD_MAX_CONNS, &inner.max_connections_per_key)
            .field(DEBUG_FIELD_HANDSHAKES, &inner.handshakes_per_sec)
            .field(DEBUG_FIELD_MONITOR, &inner.monitor_only)
            .finish()
    }
}

/// Core compiled policy lookup, frame metering, and header stamping on [`WsRateLimitEngineInner`].
impl WsRateLimitEngineInner {
    /// Checks whether normalized `path` matches an exact or segment-bounded excluded path rule.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `path` bypasses WebSocket rate limiting.
    #[inline]
    pub(crate) fn is_path_excluded(&self, path: &str) -> bool {
        let Self {
            has_exclusions,
            excluded_exact_len_mask,
            excluded_exact_small,
            excluded_exact_set,
            excluded_prefix_mask,
            excluded_root_prefix,
            excluded_prefixes,
            ..
        } = self;
        if !*has_exclusions {
            return false;
        }
        let plen: usize = path.len();
        let len_hit: bool = plen >= 64 || ((*excluded_exact_len_mask >> plen) & 1) != 0;
        if len_hit {
            if !excluded_exact_small.is_empty() {
                for exact in excluded_exact_small.iter() {
                    if exact.as_ref() == path {
                        return true;
                    }
                }
            } else if !excluded_exact_set.is_empty() && excluded_exact_set.contains(path) {
                return true;
            }
        }
        if *excluded_root_prefix {
            return true;
        }
        if !excluded_prefixes.is_empty()
            && plen > 1
            && bitset_contains(excluded_prefix_mask, path.as_bytes()[1])
        {
            for prefix in excluded_prefixes.iter() {
                if matches_segment_prefix(path, prefix.as_ref()) {
                    return true;
                }
            }
        }
        false
    }

    /// Resolves the active per-prefix or global default WebSocket quota policy for `path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized request path.
    ///
    /// # Returns
    ///
    /// - `ActiveWsPolicy` - Resolved quota parameters tuple.
    #[inline]
    pub(crate) fn resolve_policy(&self, path: &str) -> ActiveWsPolicy {
        let Self {
            max_connections_per_key,
            handshakes_per_sec,
            handshake_burst_ns,
            messages_per_sec,
            message_burst_ns,
            bytes_per_sec,
            byte_burst_ns,
            max_frame_bytes,
            rule_prefix_mask,
            root_rule_index,
            path_rules,
            ..
        } = self;
        if !path_rules.is_empty() {
            if path.len() > 1 && bitset_contains(rule_prefix_mask, path.as_bytes()[1]) {
                for (idx, rule) in path_rules.iter().enumerate() {
                    if rule.prefix.as_ref() != ROOT_PATH
                        && matches_segment_prefix(path, rule.prefix.as_ref())
                    {
                        return (
                            idx + 1,
                            rule.max_connections_per_key,
                            rule.handshakes_per_sec,
                            rule.handshake_burst_ns,
                            rule.messages_per_sec,
                            rule.message_burst_ns,
                            rule.bytes_per_sec,
                            rule.byte_burst_ns,
                            rule.bytes_per_sec,
                            rule.max_frame_bytes,
                        );
                    }
                }
            }
            if let Some(root_idx) = *root_rule_index {
                let rule: &CompiledWsPathRule = &path_rules[root_idx];
                return (
                    root_idx + 1,
                    rule.max_connections_per_key,
                    rule.handshakes_per_sec,
                    rule.handshake_burst_ns,
                    rule.messages_per_sec,
                    rule.message_burst_ns,
                    rule.bytes_per_sec,
                    rule.byte_burst_ns,
                    rule.bytes_per_sec,
                    rule.max_frame_bytes,
                );
            }
        }
        (
            0,
            *max_connections_per_key,
            *handshakes_per_sec,
            *handshake_burst_ns,
            *messages_per_sec,
            *message_burst_ns,
            *bytes_per_sec,
            *byte_burst_ns,
            *bytes_per_sec,
            *max_frame_bytes,
        )
    }

    /// Resolves frame-level `(messages_per_sec, message_burst_ns, bytes_per_sec, byte_burst_ns, max_frame_bytes)` by `rule_idx`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Rule scope index (`0` default, `1..` path rule).
    ///
    /// # Returns
    ///
    /// - `(u64, u64, u64, u64, usize)` - Frame quota tuple.
    #[inline]
    pub(crate) fn frame_policy_for_rule(&self, rule_idx: usize) -> (u64, u64, u64, u64, usize) {
        let Self {
            messages_per_sec,
            message_burst_ns,
            bytes_per_sec,
            byte_burst_ns,
            max_frame_bytes,
            path_rules,
            ..
        } = self;
        if rule_idx > 0
            && let Some(rule) = path_rules.get(rule_idx - 1)
        {
            return (
                rule.messages_per_sec,
                rule.message_burst_ns,
                rule.bytes_per_sec,
                rule.byte_burst_ns,
                rule.max_frame_bytes,
            );
        }
        (
            *messages_per_sec,
            *message_burst_ns,
            *bytes_per_sec,
            *byte_burst_ns,
            *max_frame_bytes,
        )
    }

    /// Enforces payload-size, message-rate, and byte-bandwidth limits for one WebSocket frame.
    ///
    /// # Arguments
    ///
    /// - `u64` - Non-zero 64-bit bucket key digest.
    /// - `usize` - Rule scope index (`0` default, `1..` path rule).
    /// - `usize` - Frame payload length in bytes.
    /// - `u64` - Monotonic timestamp in nanoseconds.
    ///
    /// # Returns
    ///
    /// - `WsFrameDecision` - Frame admission or quota rejection decision.
    #[inline]
    pub(crate) fn check_frame_inner(
        &self,
        key_hash: u64,
        rule_idx: usize,
        payload_bytes: usize,
        now_ns: u64,
    ) -> WsFrameDecision {
        let Self {
            enabled,
            monitor_only,
            shards,
            telemetry,
            ..
        } = self;
        let stripe: &WsTelemetryStripe = &telemetry[current_telemetry_stripe_index()];
        if !*enabled {
            stripe.frames_allowed.fetch_add(1, Ordering::Relaxed);
            return WsFrameDecision::Allow {
                remaining_messages: u64::MAX,
                remaining_bytes: u64::MAX,
            };
        }
        let (msg_per_sec, msg_burst_ns, bytes_per_sec, byte_burst_ns, max_frame_bytes): (
            u64,
            u64,
            u64,
            u64,
            usize,
        ) = self.frame_policy_for_rule(rule_idx);
        if payload_bytes > max_frame_bytes {
            if *monitor_only {
                stripe
                    .monitor_only_violations
                    .fetch_add(1, Ordering::Relaxed);
                stripe.frames_allowed.fetch_add(1, Ordering::Relaxed);
                return WsFrameDecision::Allow {
                    remaining_messages: 0,
                    remaining_bytes: 0,
                };
            }
            stripe
                .frames_rejected_payload
                .fetch_add(1, Ordering::Relaxed);
            return WsFrameDecision::RejectPayloadTooLarge {
                max_frame_bytes,
                observed_bytes: payload_bytes,
            };
        }
        let (_, _, slot): (usize, usize, &WsKeySlot) = resolve_ws_key_slot(shards, key_hash.max(1));
        let msg_out: GcraOutcome = consume_gcra_atomic(
            &slot.message_tat_ns,
            now_ns,
            1,
            msg_per_sec,
            msg_burst_ns,
            *monitor_only,
        );
        if !msg_out.allowed {
            if *monitor_only {
                stripe
                    .monitor_only_violations
                    .fetch_add(1, Ordering::Relaxed);
                stripe.frames_allowed.fetch_add(1, Ordering::Relaxed);
                return WsFrameDecision::Allow {
                    remaining_messages: 0,
                    remaining_bytes: 0,
                };
            }
            stripe.frames_rejected_rate.fetch_add(1, Ordering::Relaxed);
            return WsFrameDecision::RejectMessageRateExceeded {
                retry_after_ms: msg_out.wait_ns.div_ceil(NANOS_PER_MS).max(1),
            };
        }
        let byte_out: GcraOutcome = consume_gcra_atomic(
            &slot.byte_tat_ns,
            now_ns,
            payload_bytes as u64,
            bytes_per_sec,
            byte_burst_ns,
            *monitor_only,
        );
        if !byte_out.allowed {
            if *monitor_only {
                stripe
                    .monitor_only_violations
                    .fetch_add(1, Ordering::Relaxed);
                stripe.frames_allowed.fetch_add(1, Ordering::Relaxed);
                return WsFrameDecision::Allow {
                    remaining_messages: msg_out.remaining,
                    remaining_bytes: 0,
                };
            }
            stripe
                .frames_rejected_bandwidth
                .fetch_add(1, Ordering::Relaxed);
            return WsFrameDecision::RejectBandwidthExceeded {
                retry_after_ms: byte_out.wait_ns.div_ceil(NANOS_PER_MS).max(1),
            };
        }
        stripe.frames_allowed.fetch_add(1, Ordering::Relaxed);
        if payload_bytes > 0 {
            stripe
                .total_frame_bytes
                .fetch_add(payload_bytes as u64, Ordering::Relaxed);
        }
        WsFrameDecision::Allow {
            remaining_messages: msg_out.remaining,
            remaining_bytes: byte_out.remaining,
        }
    }

    /// Stamps `X-WS-RateLimit-*` and diagnostic action headers onto `response`.
    ///
    /// # Arguments
    ///
    /// - `&mut Response` - Outgoing HTTP response.
    /// - `&WsRateLimitSummary` - Recorded handshake summary.
    /// - `&WsTelemetryStripe` - Calling thread's telemetry stripe.
    #[inline]
    pub(crate) fn stamp_response_headers(
        &self,
        response: &mut Response,
        summary: &WsRateLimitSummary,
        stripe: &WsTelemetryStripe,
    ) {
        let Self {
            emit_headers,
            emit_action_header,
            handshakes_per_sec,
            max_connections_per_key,
            default_limit_str,
            default_max_conns_str,
            ..
        } = self;
        let decision: WsRateLimitDecision = summary.get_decision();
        if decision == WsRateLimitDecision::NotWebSocket {
            return;
        }
        let headers: &mut ResponseHeaders = response.get_mut_headers();
        if *emit_headers && summary.get_handshake_limit() > 0 {
            let mut limit_buf: DecimalStackBuf =
                [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
            let limit_str: &str = if summary.get_handshake_limit() == *handshakes_per_sec {
                default_limit_str.as_ref()
            } else {
                format_u64_stack(summary.get_handshake_limit(), &mut limit_buf)
            };
            let mut rem_buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
            let rem_str: &str = format_u64_stack(summary.get_handshake_remaining(), &mut rem_buf);
            let mut conn_buf: DecimalStackBuf =
                [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
            let conn_str: &str =
                format_u64_stack(summary.get_active_connections() as u64, &mut conn_buf);
            let mut max_conn_buf: DecimalStackBuf =
                [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
            let max_conn_str: &str = if summary.get_max_connections() == *max_connections_per_key {
                default_max_conns_str.as_ref()
            } else {
                format_u64_stack(summary.get_max_connections() as u64, &mut max_conn_buf)
            };
            set_response_header_fast(headers, RESP_HDR_LIMIT_LOWER, limit_str);
            set_response_header_fast(headers, RESP_HDR_REMAINING_LOWER, rem_str);
            set_response_header_fast(headers, RESP_HDR_CONNECTIONS_LOWER, conn_str);
            set_response_header_fast(headers, RESP_HDR_MAX_CONNECTIONS_LOWER, max_conn_str);
            stripe.headers_written.fetch_add(1, Ordering::Relaxed);
        }
        if *emit_action_header {
            let label: &'static str = decision.action_label(summary.get_monitor_only());
            set_response_header_fast(headers, RESP_HDR_ACTION_LOWER, label);
        }
    }
}

/// Public compilation, handshake evaluation, frame quota, and telemetry API on [`WsRateLimitEngine`].
impl WsRateLimitEngine {
    /// Compiles and validates `config` into an immutable lock-free 64-shard [`WsRateLimitEngine`].
    ///
    /// # Arguments
    ///
    /// - `&WsRateLimitConfig` - Declarative plugin configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, WsRateLimitError>` - Compiled engine handle or validation error.
    pub fn compile(config: &WsRateLimitConfig) -> Result<Self, WsRateLimitError> {
        let max_conns: usize = config.get_max_connections_per_key();
        let hs_rate: u64 = config.get_handshakes_per_sec();
        let hs_burst: u64 = config.get_handshake_burst();
        let msg_rate: u64 = config.get_messages_per_sec();
        let msg_burst: u64 = config.get_message_burst();
        let byte_rate: u64 = config.get_bytes_per_sec();
        let byte_burst: u64 = config.get_byte_burst();
        let max_frame: usize = config.get_max_frame_bytes();
        if max_conns == 0
            || hs_rate == 0
            || hs_burst == 0
            || msg_rate == 0
            || msg_burst == 0
            || byte_rate == 0
            || byte_burst == 0
            || max_frame == 0
        {
            return Err(WsRateLimitError::InvalidLimit);
        }
        let min_win: u8 = config.get_min_deflate_window_bits();
        if !(8..=15).contains(&min_win) {
            return Err(WsRateLimitError::InvalidWindowBits);
        }
        let tenant_header_lower: String = validate_header_name(config.get_tenant_header())?;
        let reject_ct: String = validate_header_value(config.get_reject_content_type())?;
        let mut trusted_v4: Vec<CompiledIpv4Cidr> = Vec::new();
        let mut trusted_v6: Vec<CompiledIpv6Cidr> = Vec::new();
        for cidr in config.get_trusted_proxy_cidrs() {
            let (v4_opt, v6_opt): (Option<CompiledIpv4Cidr>, Option<CompiledIpv6Cidr>) =
                parse_trusted_cidr(cidr)?;
            if let Some(v4) = v4_opt {
                trusted_v4.push(v4);
            }
            if let Some(v6) = v6_opt {
                trusted_v6.push(v6);
            }
        }
        let has_trusted_proxies: bool = !trusted_v4.is_empty() || !trusted_v6.is_empty();
        let mut allowed_origins: Vec<CompiledOriginRule> =
            Vec::with_capacity(config.get_allowed_origins().len());
        for raw_origin in config.get_allowed_origins() {
            allowed_origins.push(compile_origin_rule(raw_origin)?);
        }
        let mut exact_vec: Vec<Box<str>> = Vec::with_capacity(config.get_excluded_paths().len());
        let mut exact_len_mask: u64 = 0;
        for raw in config.get_excluded_paths() {
            let norm: String = normalize_config_path(raw)?;
            if norm.len() < 64 {
                exact_len_mask |= 1u64 << norm.len();
            }
            exact_vec.push(norm.into_boxed_str());
        }
        let (excluded_exact_small, excluded_exact_set): (Box<[Box<str>]>, HashSet<Box<str>>) =
            if exact_vec.len() <= EXACT_LINEAR_THRESHOLD {
                (exact_vec.into_boxed_slice(), HashSet::new())
            } else {
                let set: HashSet<Box<str>> = exact_vec.into_iter().collect();
                (Box::new([]), set)
            };
        let mut excluded_prefix_vec: Vec<String> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        let mut excluded_prefix_mask: ByteBitset256 = [0u64; 4];
        let mut excluded_root_prefix: bool = false;
        for raw in config.get_excluded_prefixes() {
            let norm: String = normalize_config_path(raw)?;
            if norm == ROOT_PATH {
                excluded_root_prefix = true;
            } else {
                bitset_set(&mut excluded_prefix_mask, norm.as_bytes()[1]);
            }
            excluded_prefix_vec.push(norm);
        }
        excluded_prefix_vec.sort_by_key(|p: &String| Reverse(p.len()));
        let excluded_prefix_boxed: Box<[Box<str>]> = excluded_prefix_vec
            .into_iter()
            .map(String::into_boxed_str)
            .collect::<Vec<Box<str>>>()
            .into_boxed_slice();
        let has_exclusions: bool = !excluded_exact_small.is_empty()
            || !excluded_exact_set.is_empty()
            || !excluded_prefix_boxed.is_empty();
        let mut compiled_rules: Vec<CompiledWsPathRule> =
            Vec::with_capacity(config.get_path_rules().len());
        for rule in config.get_path_rules() {
            if rule.get_max_connections_per_key() == 0
                || rule.get_handshakes_per_sec() == 0
                || rule.get_handshake_burst() == 0
                || rule.get_messages_per_sec() == 0
                || rule.get_message_burst() == 0
                || rule.get_bytes_per_sec() == 0
                || rule.get_byte_burst() == 0
                || rule.get_max_frame_bytes() == 0
            {
                return Err(WsRateLimitError::InvalidLimit);
            }
            let norm: String = normalize_config_path(rule.get_prefix())?;
            compiled_rules.push(CompiledWsPathRule {
                prefix: norm.into_boxed_str(),
                max_connections_per_key: rule.get_max_connections_per_key(),
                handshakes_per_sec: rule.get_handshakes_per_sec(),
                handshake_burst_ns: compute_burst_ns(
                    rule.get_handshake_burst(),
                    rule.get_handshakes_per_sec(),
                ),
                messages_per_sec: rule.get_messages_per_sec(),
                message_burst_ns: compute_burst_ns(
                    rule.get_message_burst(),
                    rule.get_messages_per_sec(),
                ),
                bytes_per_sec: rule.get_bytes_per_sec(),
                byte_burst_ns: compute_burst_ns(rule.get_byte_burst(), rule.get_bytes_per_sec()),
                max_frame_bytes: rule.get_max_frame_bytes(),
            });
        }
        compiled_rules.sort_by(|a: &CompiledWsPathRule, b: &CompiledWsPathRule| {
            b.prefix
                .len()
                .cmp(&a.prefix.len())
                .then(a.prefix.cmp(&b.prefix))
        });
        let mut rule_prefix_mask: ByteBitset256 = [0u64; 4];
        let mut root_rule_index: Option<usize> = None;
        for (idx, rule) in compiled_rules.iter().enumerate() {
            if rule.prefix.as_ref() == ROOT_PATH {
                if root_rule_index.is_none() {
                    root_rule_index = Some(idx);
                }
            } else {
                bitset_set(&mut rule_prefix_mask, rule.prefix.as_bytes()[1]);
            }
        }
        let emit_headers: bool = config.get_emit_headers();
        let emit_action: bool = config.get_emit_action_header();
        let limit_hdr: Option<u64> = if emit_headers { Some(hs_rate) } else { None };
        let rate_action: Option<&str> = if emit_action {
            Some(ACTION_RATE_LIMITED)
        } else {
            None
        };
        let conn_action: Option<&str> = if emit_action {
            Some(ACTION_CONN_LIMITED)
        } else {
            None
        };
        let origin_action: Option<&str> = if emit_action {
            Some(ACTION_ORIGIN_FORBIDDEN)
        } else {
            None
        };
        let bad_action: Option<&str> = if emit_action {
            Some(ACTION_BAD_UPGRADE)
        } else {
            None
        };
        let rate_body: &str = config.get_rate_limit_body().as_str();
        let conn_body: &str = config.get_connection_limit_body().as_str();
        let origin_body: &str = config.get_origin_reject_body().as_str();
        let bad_body: &str = config.get_bad_upgrade_body().as_str();
        let prebuilt_429_wire: Box<[u8]> = build_reject_wire_frame(
            HttpStatus::TooManyRequests,
            (&reject_ct, rate_body),
            (Some(1), limit_hdr, rate_action),
            false,
        );
        let prebuilt_429_head_wire: Box<[u8]> = build_reject_wire_frame(
            HttpStatus::TooManyRequests,
            (&reject_ct, rate_body),
            (Some(1), limit_hdr, rate_action),
            true,
        );
        let prebuilt_503_wire: Box<[u8]> = build_reject_wire_frame(
            HttpStatus::ServiceUnavailable,
            (&reject_ct, conn_body),
            (Some(1), None, conn_action),
            false,
        );
        let prebuilt_503_head_wire: Box<[u8]> = build_reject_wire_frame(
            HttpStatus::ServiceUnavailable,
            (&reject_ct, conn_body),
            (Some(1), None, conn_action),
            true,
        );
        let prebuilt_403_wire: Box<[u8]> = build_reject_wire_frame(
            HttpStatus::Forbidden,
            (&reject_ct, origin_body),
            (None, None, origin_action),
            false,
        );
        let prebuilt_403_head_wire: Box<[u8]> = build_reject_wire_frame(
            HttpStatus::Forbidden,
            (&reject_ct, origin_body),
            (None, None, origin_action),
            true,
        );
        let prebuilt_400_wire: Box<[u8]> = build_reject_wire_frame(
            HttpStatus::BadRequest,
            (&reject_ct, bad_body),
            (None, None, bad_action),
            false,
        );
        let prebuilt_400_head_wire: Box<[u8]> = build_reject_wire_frame(
            HttpStatus::BadRequest,
            (&reject_ct, bad_body),
            (None, None, bad_action),
            true,
        );
        let shards: Box<WsShardArray> = Box::new(from_fn(|_: usize| WsRateShard::default()));
        let telemetry: Box<TelemetryStripeArray> =
            Box::new(from_fn(|_: usize| WsTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(WsRateLimitEngineInner {
                enabled: config.get_enabled(),
                key_source: config.get_key_source(),
                tenant_header_lower: tenant_header_lower.into_boxed_str(),
                trusted_v4: trusted_v4.into_boxed_slice(),
                trusted_v6: trusted_v6.into_boxed_slice(),
                has_trusted_proxies,
                max_connections_per_key: max_conns,
                max_total_connections: config.get_max_total_connections(),
                handshakes_per_sec: hs_rate,
                handshake_burst_ns: compute_burst_ns(hs_burst, hs_rate),
                messages_per_sec: msg_rate,
                message_burst_ns: compute_burst_ns(msg_burst, msg_rate),
                bytes_per_sec: byte_rate,
                byte_burst_ns: compute_burst_ns(byte_burst, byte_rate),
                max_frame_bytes: max_frame,
                block_compression_extensions: config.get_block_compression_extensions(),
                max_extensions_len: config.get_max_extensions_len(),
                max_extension_count: config.get_max_extension_count(),
                min_deflate_window_bits: min_win,
                strict_upgrade_validation: config.get_strict_upgrade_validation(),
                allowed_origins: allowed_origins.into_boxed_slice(),
                require_origin_header: config.get_require_origin_header(),
                has_exclusions,
                excluded_exact_len_mask: exact_len_mask,
                excluded_exact_small,
                excluded_exact_set,
                excluded_prefix_mask,
                excluded_root_prefix,
                excluded_prefixes: excluded_prefix_boxed,
                rule_prefix_mask,
                root_rule_index,
                path_rules: compiled_rules.into_boxed_slice(),
                monitor_only: config.get_monitor_only(),
                emit_headers,
                emit_action_header: emit_action,
                reject_content_type: reject_ct.into_boxed_str(),
                rate_limit_body: rate_body.to_owned().into_boxed_str(),
                connection_limit_body: conn_body.to_owned().into_boxed_str(),
                origin_reject_body: origin_body.to_owned().into_boxed_str(),
                bad_upgrade_body: bad_body.to_owned().into_boxed_str(),
                prebuilt_429_wire,
                prebuilt_429_head_wire,
                prebuilt_503_wire,
                prebuilt_503_head_wire,
                prebuilt_403_wire,
                prebuilt_403_head_wire,
                prebuilt_400_wire,
                prebuilt_400_head_wire,
                default_limit_str: hs_rate.to_string().into_boxed_str(),
                default_max_conns_str: max_conns.to_string().into_boxed_str(),
                total_active_conns: PaddedTotalConns::default(),
                shards,
                telemetry,
            }),
        })
    }

    /// Resets all 64 shards and the global active-connection counter to an empty state.
    pub fn reset_buckets(&self) {
        let Self { inner } = self;
        inner.total_active_conns.count.store(0, Ordering::Release);
        for shard in inner.shards.iter() {
            for slot in shard.slots.iter() {
                slot.key_hash.store(0, Ordering::Release);
                slot.active_conns.store(0, Ordering::Release);
                slot.handshake_tat_ns.store(0, Ordering::Release);
                slot.message_tat_ns.store(0, Ordering::Release);
                slot.byte_tat_ns.store(0, Ordering::Release);
            }
        }
    }

    /// Evaluates a WebSocket handshake request at explicit monotonic timestamp `now_ns`.
    ///
    /// On admission (`AllowAdmitted`), attaches a panic-safe [`WsConnectionGuard`] under [`WS_RATELIMIT_GUARD_ATTR`]
    /// and a [`WsRateLimitSummary`] under [`WS_RATELIMIT_ATTR`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `Option<SocketAddr>` - Optional peer socket address.
    /// - `u64` - Monotonic timestamp in nanoseconds.
    ///
    /// # Returns
    ///
    /// - `WsRateLimitSummary` - Recorded handshake evaluation summary.
    pub fn evaluate_handshake_at(
        &self,
        ctx: &mut Context,
        peer_addr: Option<SocketAddr>,
        now_ns: u64,
    ) -> WsRateLimitSummary {
        let _: Option<(u8, u64, u64)> = self.evaluate_handshake_internal(ctx, peer_addr, now_ns);
        find_summary_ref(ctx).cloned().unwrap_or_default()
    }

    /// Evaluates a WebSocket handshake request using the live monotonic clock.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `Option<SocketAddr>` - Optional peer socket address.
    ///
    /// # Returns
    ///
    /// - `WsRateLimitSummary` - Recorded handshake evaluation summary.
    pub fn evaluate_handshake(
        &self,
        ctx: &mut Context,
        peer_addr: Option<SocketAddr>,
    ) -> WsRateLimitSummary {
        self.evaluate_handshake_at(ctx, peer_addr, monotonic_now_ns())
    }

    /// Enforces per-frame payload-size, message-rate, and byte-bandwidth quotas directly by `(key_hash, rule_index)` at `now_ns`.
    ///
    /// # Arguments
    ///
    /// - `u64` - Non-zero 64-bit bucket key digest from [`WsRateLimitSummary::get_key_hash`].
    /// - `usize` - Rule scope index from [`WsRateLimitSummary::get_rule_index`].
    /// - `usize` - Payload size in bytes.
    /// - `u64` - Monotonic timestamp in nanoseconds.
    ///
    /// # Returns
    ///
    /// - `WsFrameDecision` - Frame admission or quota rejection decision.
    #[must_use]
    #[inline]
    pub fn check_frame_at(
        &self,
        key_hash: u64,
        rule_index: usize,
        payload_bytes: usize,
        now_ns: u64,
    ) -> WsFrameDecision {
        let Self { inner } = self;
        inner.check_frame_inner(key_hash, rule_index, payload_bytes, now_ns)
    }

    /// Enforces per-frame payload-size, message-rate, and byte-bandwidth quotas using the live monotonic clock.
    ///
    /// # Arguments
    ///
    /// - `u64` - Non-zero 64-bit bucket key digest.
    /// - `usize` - Rule scope index (`0` default, `1..` path rule).
    /// - `usize` - Payload size in bytes.
    ///
    /// # Returns
    ///
    /// - `WsFrameDecision` - Frame admission or quota rejection decision.
    #[must_use]
    #[inline]
    pub fn check_frame(
        &self,
        key_hash: u64,
        rule_index: usize,
        payload_bytes: usize,
    ) -> WsFrameDecision {
        self.check_frame_at(key_hash, rule_index, payload_bytes, monotonic_now_ns())
    }

    /// Core zero-allocation synchronous handshake evaluator updating keep-alive summary slots in place.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `Option<SocketAddr>` - Optional peer socket address.
    /// - `u64` - Monotonic timestamp in nanoseconds.
    ///
    /// # Returns
    ///
    /// - `Option<(u8, u64, u64)>` - `None` when allowed/monitored/non-WS, or `Some((reject_kind, retry_after_secs, handshake_limit))`.
    pub(crate) fn evaluate_handshake_internal(
        &self,
        ctx: &mut Context,
        peer_addr: Option<SocketAddr>,
        now_ns: u64,
    ) -> Option<(u8, u64, u64)> {
        let Self { inner } = self;
        let stripe: &WsTelemetryStripe = &inner.telemetry[current_telemetry_stripe_index()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            stripe.allowed_disabled.fetch_add(1, Ordering::Relaxed);
            put_summary_in_place(
                ctx,
                WsRateLimitDecision::AllowDisabled,
                (0, 0, 0, 0),
                (0, 0, 0),
                (false, false, EMPTY_STR),
            );
            return None;
        }
        if is_request_bypassed(ctx) {
            stripe.allowed_excluded.fetch_add(1, Ordering::Relaxed);
            put_summary_in_place(
                ctx,
                WsRateLimitDecision::AllowExcluded,
                (0, 0, 0, 0),
                (0, 0, 0),
                (false, false, EMPTY_STR),
            );
            return None;
        }
        let read_proxy: bool = inner.has_trusted_proxies
            && matches!(
                inner.key_source,
                WsKeySource::ClientIp | WsKeySource::IpAndSubprotocol
            );
        let tenant_hdr: &str = if inner.key_source == WsKeySource::TenantHeader {
            inner.tenant_header_lower.as_ref()
        } else {
            EMPTY_STR
        };
        let (upgrade_kind, origin_ok, path_excluded, policy, key_len, key_hash, key_stack): (
            UpgradeScanKind,
            bool,
            bool,
            ActiveWsPolicy,
            usize,
            u64,
            KeyStackBuf,
        ) = {
            let req: &Request = ctx.get_request();
            let scanned: ScannedWsHeaders<'_> =
                scan_ws_headers(req.get_headers(), tenant_hdr, read_proxy);
            let kind: UpgradeScanKind = classify_ws_upgrade(&scanned, inner);
            if kind == UpgradeScanKind::NotWebSocket {
                (
                    kind,
                    true,
                    false,
                    (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
                    0,
                    0,
                    [const { MaybeUninit::uninit() }; KEY_STACK_CAP],
                )
            } else {
                let path_norm: &str = normalize_request_path(req.get_path().as_str());
                let excluded: bool = inner.is_path_excluded(path_norm);
                let pol: ActiveWsPolicy = inner.resolve_policy(path_norm);
                let orig_ok: bool = is_origin_allowed(
                    scanned.origin,
                    &inner.allowed_origins,
                    inner.require_origin_header,
                );
                let mut kbuf: KeyStackBuf = [const { MaybeUninit::uninit() }; KEY_STACK_CAP];
                let (kstr, khash): (&str, u64) =
                    resolve_ws_bucket_key(inner, pol.0, peer_addr, &scanned, &mut kbuf);
                let kbytes: &[u8] = kstr.as_bytes();
                let copy_len: usize = kbytes.len().min(KEY_STACK_CAP);
                let mut copied: KeyStackBuf = [const { MaybeUninit::uninit() }; KEY_STACK_CAP];
                let mut i: usize = 0;
                while i < copy_len {
                    copied[i].write(kbytes[i]);
                    i += 1;
                }
                (kind, orig_ok, excluded, pol, copy_len, khash, copied)
            }
        };
        if upgrade_kind == UpgradeScanKind::NotWebSocket {
            stripe.non_websocket_passed.fetch_add(1, Ordering::Relaxed);
            put_summary_in_place(
                ctx,
                WsRateLimitDecision::NotWebSocket,
                (0, 0, 0, 0),
                (0, 0, 0),
                (false, false, EMPTY_STR),
            );
            return None;
        }
        if path_excluded {
            stripe.allowed_excluded.fetch_add(1, Ordering::Relaxed);
            put_summary_in_place(
                ctx,
                WsRateLimitDecision::AllowExcluded,
                (0, 0, 0, 0),
                (0, 0, 0),
                (false, false, EMPTY_STR),
            );
            return None;
        }
        let client_key: &str = unsafe {
            from_utf8_unchecked(from_raw_parts(key_stack.as_ptr().cast::<u8>(), key_len))
        };
        let (rule_idx, max_conns, hs_per_sec, hs_burst_ns, _, _, _, _, _, _): ActiveWsPolicy =
            policy;
        if upgrade_kind == UpgradeScanKind::Malformed {
            if inner.monitor_only {
                stripe
                    .monitor_only_violations
                    .fetch_add(1, Ordering::Relaxed);
                put_summary_in_place(
                    ctx,
                    WsRateLimitDecision::RejectBadUpgrade,
                    (key_hash, rule_idx, hs_per_sec, 0),
                    (0, max_conns, 0),
                    (true, false, client_key),
                );
                return None;
            }
            stripe.rejected_bad_upgrade.fetch_add(1, Ordering::Relaxed);
            put_summary_in_place(
                ctx,
                WsRateLimitDecision::RejectBadUpgrade,
                (key_hash, rule_idx, hs_per_sec, 0),
                (0, max_conns, 0),
                (false, true, client_key),
            );
            return Some((PENDING_REJECT_BAD_UPGRADE, 0, hs_per_sec));
        }
        if upgrade_kind == UpgradeScanKind::CompressionBomb {
            if inner.monitor_only {
                stripe
                    .monitor_only_violations
                    .fetch_add(1, Ordering::Relaxed);
                put_summary_in_place(
                    ctx,
                    WsRateLimitDecision::RejectCompressionBomb,
                    (key_hash, rule_idx, hs_per_sec, 0),
                    (0, max_conns, 0),
                    (true, false, client_key),
                );
                return None;
            }
            stripe
                .rejected_compression_bomb
                .fetch_add(1, Ordering::Relaxed);
            put_summary_in_place(
                ctx,
                WsRateLimitDecision::RejectCompressionBomb,
                (key_hash, rule_idx, hs_per_sec, 0),
                (0, max_conns, 0),
                (false, true, client_key),
            );
            return Some((PENDING_REJECT_BAD_UPGRADE, 0, hs_per_sec));
        }
        if !origin_ok {
            if inner.monitor_only {
                stripe
                    .monitor_only_violations
                    .fetch_add(1, Ordering::Relaxed);
                put_summary_in_place(
                    ctx,
                    WsRateLimitDecision::RejectOriginForbidden,
                    (key_hash, rule_idx, hs_per_sec, 0),
                    (0, max_conns, 0),
                    (true, false, client_key),
                );
                return None;
            }
            stripe.rejected_origin.fetch_add(1, Ordering::Relaxed);
            put_summary_in_place(
                ctx,
                WsRateLimitDecision::RejectOriginForbidden,
                (key_hash, rule_idx, hs_per_sec, 0),
                (0, max_conns, 0),
                (false, true, client_key),
            );
            return Some((PENDING_REJECT_ORIGIN, 0, hs_per_sec));
        }
        let (shard_idx, slot_idx, slot): (usize, usize, &WsKeySlot) =
            resolve_ws_key_slot(&inner.shards, key_hash);
        let hs_out: GcraOutcome = consume_gcra_atomic(
            &slot.handshake_tat_ns,
            now_ns,
            1,
            hs_per_sec,
            hs_burst_ns,
            inner.monitor_only,
        );
        if !hs_out.allowed {
            let retry_secs: u64 = retry_after_secs_from_ns(hs_out.wait_ns);
            let cur_conns: usize = slot.active_conns.load(Ordering::Relaxed);
            if inner.monitor_only {
                stripe
                    .monitor_only_violations
                    .fetch_add(1, Ordering::Relaxed);
                put_summary_in_place(
                    ctx,
                    WsRateLimitDecision::RejectHandshakeRateExceeded,
                    (key_hash, rule_idx, hs_per_sec, 0),
                    (cur_conns, max_conns, retry_secs),
                    (true, false, client_key),
                );
                return None;
            }
            stripe
                .rejected_handshake_rate
                .fetch_add(1, Ordering::Relaxed);
            put_summary_in_place(
                ctx,
                WsRateLimitDecision::RejectHandshakeRateExceeded,
                (key_hash, rule_idx, hs_per_sec, 0),
                (cur_conns, max_conns, retry_secs),
                (false, true, client_key),
            );
            return Some((PENDING_REJECT_RATE, retry_secs, hs_per_sec));
        }
        if inner.monitor_only {
            let cur_conns: usize = slot.active_conns.load(Ordering::Relaxed);
            let cur_total: usize = inner.total_active_conns.count.load(Ordering::Relaxed);
            if inner.max_total_connections > 0 && cur_total >= inner.max_total_connections {
                stripe
                    .monitor_only_violations
                    .fetch_add(1, Ordering::Relaxed);
                put_summary_in_place(
                    ctx,
                    WsRateLimitDecision::RejectGlobalConnectionLimitExceeded,
                    (key_hash, rule_idx, hs_per_sec, hs_out.remaining),
                    (cur_conns, max_conns, 1),
                    (true, false, client_key),
                );
                return None;
            }
            if cur_conns >= max_conns {
                stripe
                    .monitor_only_violations
                    .fetch_add(1, Ordering::Relaxed);
                put_summary_in_place(
                    ctx,
                    WsRateLimitDecision::RejectConnectionLimitExceeded,
                    (key_hash, rule_idx, hs_per_sec, hs_out.remaining),
                    (cur_conns, max_conns, 1),
                    (true, false, client_key),
                );
                return None;
            }
            stripe.handshakes_admitted.fetch_add(1, Ordering::Relaxed);
            put_summary_in_place(
                ctx,
                WsRateLimitDecision::MonitorObserved,
                (key_hash, rule_idx, hs_per_sec, hs_out.remaining),
                (cur_conns, max_conns, 0),
                (true, false, client_key),
            );
            return None;
        }
        if try_cas_inc_bounded(&inner.total_active_conns.count, inner.max_total_connections)
            .is_none()
        {
            let cur_conns: usize = slot.active_conns.load(Ordering::Relaxed);
            stripe
                .rejected_global_connection_limit
                .fetch_add(1, Ordering::Relaxed);
            put_summary_in_place(
                ctx,
                WsRateLimitDecision::RejectGlobalConnectionLimitExceeded,
                (key_hash, rule_idx, hs_per_sec, hs_out.remaining),
                (cur_conns, max_conns, 1),
                (false, true, client_key),
            );
            return Some((PENDING_REJECT_GLOBAL_CONN, 1, hs_per_sec));
        }
        let Some(active_conns) = try_cas_inc_bounded(&slot.active_conns, max_conns) else {
            cas_dec_saturating(&inner.total_active_conns.count);
            let cur_conns: usize = slot.active_conns.load(Ordering::Relaxed);
            stripe
                .rejected_connection_limit
                .fetch_add(1, Ordering::Relaxed);
            put_summary_in_place(
                ctx,
                WsRateLimitDecision::RejectConnectionLimitExceeded,
                (key_hash, rule_idx, hs_per_sec, hs_out.remaining),
                (cur_conns, max_conns, 1),
                (false, true, client_key),
            );
            return Some((PENDING_REJECT_CONN, 1, hs_per_sec));
        };
        let guard: WsConnectionGuard = WsConnectionGuard {
            inner: Arc::new(WsConnectionGuardInner {
                engine: Arc::clone(inner),
                shard_idx,
                slot_idx,
                key_hash,
                rule_idx,
                released: AtomicBool::new(false),
            }),
        };
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if let Some(existing_slot) = find_attr_slot_mut(attrs, WS_GUARD_MAP_KEY) {
            *existing_slot = Arc::new(guard);
        } else {
            let _: Option<ArcAnySendSync> =
                attrs.insert(WS_GUARD_MAP_KEY.to_owned(), Arc::new(guard));
        }
        stripe.handshakes_admitted.fetch_add(1, Ordering::Relaxed);
        put_summary_in_place(
            ctx,
            WsRateLimitDecision::AllowAdmitted,
            (key_hash, rule_idx, hs_per_sec, hs_out.remaining),
            (active_conns, max_conns, 0),
            (false, false, client_key),
        );
        None
    }

    /// Zero-future synchronous request hook fast path.
    ///
    /// # Arguments
    ///
    /// - `&Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed/non-WS, or `None` when staged for async wire rejection.
    #[inline]
    pub(crate) fn process_request_sync(
        &self,
        stream: &Stream,
        ctx: &mut Context,
    ) -> Option<Status> {
        let Self { inner } = self;
        let peer_addr: Option<SocketAddr> = if matches!(
            inner.key_source,
            WsKeySource::ClientIp | WsKeySource::IpAndSubprotocol
        ) {
            stream.get_peer_addr().ok()
        } else {
            None
        };
        if let Some((kind, retry, limit)) =
            self.evaluate_handshake_internal(ctx, peer_addr, monotonic_now_ns())
        {
            stash_pending_reject(ctx, kind, retry, limit);
            return None;
        }
        Some(Status::Continue)
    }

    /// Sends the frozen HTTP/1.1 full/`HEAD` wire rejection or structured HTTP/2 and HTTP/3 fallback.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    /// - `(u8, u64, u64)` - Tuple `(reject_kind, retry_after_secs, handshake_limit)`.
    pub(crate) async fn send_reject(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        reject: (u8, u64, u64),
    ) {
        let Self { inner } = self;
        let (kind, retry_after_secs, handshake_limit): (u8, u64, u64) = reject;
        let is_h11: bool = ctx.get_request().get_version().is_http1_1();
        let is_head: bool = ctx.get_request().get_method().is_head();
        if is_h11 {
            if kind == PENDING_REJECT_RATE {
                if retry_after_secs <= 1 && handshake_limit == inner.handshakes_per_sec {
                    let wire: &[u8] = if is_head {
                        &inner.prebuilt_429_head_wire
                    } else {
                        &inner.prebuilt_429_wire
                    };
                    let _: Result<(), ResponseError> = stream.try_send(wire).await;
                    return;
                }
                let limit_opt: Option<u64> = if inner.emit_headers {
                    Some(handshake_limit)
                } else {
                    None
                };
                let action_opt: Option<&str> = if inner.emit_action_header {
                    Some(ACTION_RATE_LIMITED)
                } else {
                    None
                };
                let dynamic_wire: Box<[u8]> = build_reject_wire_frame(
                    HttpStatus::TooManyRequests,
                    (&inner.reject_content_type, &inner.rate_limit_body),
                    (Some(retry_after_secs.max(1)), limit_opt, action_opt),
                    is_head,
                );
                let _: Result<(), ResponseError> = stream.try_send(dynamic_wire.as_ref()).await;
                return;
            }
            let wire: &[u8] = match kind {
                PENDING_REJECT_ORIGIN => {
                    if is_head {
                        &inner.prebuilt_403_head_wire
                    } else {
                        &inner.prebuilt_403_wire
                    }
                }
                PENDING_REJECT_BAD_UPGRADE => {
                    if is_head {
                        &inner.prebuilt_400_head_wire
                    } else {
                        &inner.prebuilt_400_wire
                    }
                }
                _ => {
                    if is_head {
                        &inner.prebuilt_503_head_wire
                    } else {
                        &inner.prebuilt_503_wire
                    }
                }
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let (status, body, action_label, has_retry): (HttpStatus, &str, &str, bool) = match kind {
            PENDING_REJECT_RATE => (
                HttpStatus::TooManyRequests,
                inner.rate_limit_body.as_ref(),
                ACTION_RATE_LIMITED,
                true,
            ),
            PENDING_REJECT_ORIGIN => (
                HttpStatus::Forbidden,
                inner.origin_reject_body.as_ref(),
                ACTION_ORIGIN_FORBIDDEN,
                false,
            ),
            PENDING_REJECT_BAD_UPGRADE => (
                HttpStatus::BadRequest,
                inner.bad_upgrade_body.as_ref(),
                ACTION_BAD_UPGRADE,
                false,
            ),
            _ => (
                HttpStatus::ServiceUnavailable,
                inner.connection_limit_body.as_ref(),
                ACTION_CONN_LIMITED,
                true,
            ),
        };
        let response: &mut Response = ctx.get_mut_response();
        let _: &mut Response = response
            .set_status_code(status.code())
            .set_header(CONTENT_TYPE, inner.reject_content_type.as_ref())
            .set_body(body.as_bytes());
        if has_retry {
            let mut rbuf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
            let rstr: &str = format_u64_stack(retry_after_secs.max(1), &mut rbuf);
            let _: &mut Response = response.set_header(RETRY_AFTER, rstr);
        }
        if inner.emit_headers && kind == PENDING_REJECT_RATE {
            let mut lbuf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
            let lstr: &str = format_u64_stack(handshake_limit, &mut lbuf);
            set_response_header_fast(response.get_mut_headers(), RESP_HDR_LIMIT_LOWER, lstr);
            set_response_header_fast(
                response.get_mut_headers(),
                RESP_HDR_REMAINING_LOWER,
                ZERO_STR,
            );
        }
        if inner.emit_action_header {
            set_response_header_fast(
                response.get_mut_headers(),
                RESP_HDR_ACTION_LOWER,
                action_label,
            );
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Asynchronous request completion flushing staged rejections or running direct evaluation.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending rejection, or `Status::Continue`.
    pub(crate) async fn process_request_async(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> Status {
        let reject_opt: Option<(u8, u64, u64)> = match take_pending_reject(ctx) {
            Some(staged) => Some(staged),
            None => {
                let Self { inner } = self;
                let peer_addr: Option<SocketAddr> = if matches!(
                    inner.key_source,
                    WsKeySource::ClientIp | WsKeySource::IpAndSubprotocol
                ) {
                    stream.get_peer_addr().ok()
                } else {
                    None
                };
                self.evaluate_handshake_internal(ctx, peer_addr, monotonic_now_ns())
            }
        };
        if let Some(reject) = reject_opt {
            self.send_reject(stream, ctx, reject).await;
            return Status::Reject;
        }
        Status::Continue
    }

    /// Zero-future synchronous response fast path stamping `X-WS-RateLimit-*` headers and clearing bypass flag.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    #[inline]
    pub fn apply_response(&self, ctx: &mut Context) {
        let Self { inner } = self;
        if let Some(flag) = find_attr_ref(ctx.get_attributes(), WS_BYPASS_MAP_KEY)
            .and_then(|s: &ArcAnySendSync| s.downcast_ref::<PendingWsBypass>())
        {
            flag.bypassed.store(false, Ordering::Release);
        }
        let summary_copy: Option<WsRateLimitSummary> = find_summary_ref(ctx).cloned();
        if let Some(summary) = summary_copy {
            let stripe: &WsTelemetryStripe = &inner.telemetry[current_telemetry_stripe_index()];
            inner.stamp_response_headers(ctx.get_mut_response(), &summary, stripe);
        }
    }

    /// Aggregates all 32 cache-line-aligned atomic telemetry stripes into a point-in-time [`WsRateLimitStats`] snapshot.
    ///
    /// # Returns
    ///
    /// - `WsRateLimitStats` - Aggregated telemetry counters and live active-connection count.
    #[must_use]
    pub fn stats(&self) -> WsRateLimitStats {
        let Self { inner } = self;
        let mut snap: WsRateLimitStats = WsRateLimitStats::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.non_websocket_passed += stripe.non_websocket_passed.load(Ordering::Relaxed);
            snap.allowed_disabled += stripe.allowed_disabled.load(Ordering::Relaxed);
            snap.allowed_excluded += stripe.allowed_excluded.load(Ordering::Relaxed);
            snap.handshakes_admitted += stripe.handshakes_admitted.load(Ordering::Relaxed);
            snap.rejected_bad_upgrade += stripe.rejected_bad_upgrade.load(Ordering::Relaxed);
            snap.rejected_compression_bomb +=
                stripe.rejected_compression_bomb.load(Ordering::Relaxed);
            snap.rejected_origin += stripe.rejected_origin.load(Ordering::Relaxed);
            snap.rejected_handshake_rate += stripe.rejected_handshake_rate.load(Ordering::Relaxed);
            snap.rejected_connection_limit +=
                stripe.rejected_connection_limit.load(Ordering::Relaxed);
            snap.rejected_global_connection_limit += stripe
                .rejected_global_connection_limit
                .load(Ordering::Relaxed);
            snap.monitor_only_violations += stripe.monitor_only_violations.load(Ordering::Relaxed);
            snap.frames_allowed += stripe.frames_allowed.load(Ordering::Relaxed);
            snap.frames_rejected_payload += stripe.frames_rejected_payload.load(Ordering::Relaxed);
            snap.frames_rejected_rate += stripe.frames_rejected_rate.load(Ordering::Relaxed);
            snap.frames_rejected_bandwidth +=
                stripe.frames_rejected_bandwidth.load(Ordering::Relaxed);
            snap.total_frame_bytes += stripe.total_frame_bytes.load(Ordering::Relaxed);
            snap.connections_released += stripe.connections_released.load(Ordering::Relaxed);
            snap.headers_written += stripe.headers_written.load(Ordering::Relaxed);
        }
        snap.active_total_connections = inner.total_active_conns.count.load(Ordering::Acquire);
        snap
    }
}

/// Process-wide lifecycle controller and [`Context`] helper facade for `hyperlane-plugin-ws-ratelimit`.
impl WsRateLimitPlugin {
    /// Compiles `config` and installs it as the process-wide singleton [`WsRateLimitEngine`].
    ///
    /// # Arguments
    ///
    /// - `WsRateLimitConfig` - Declarative plugin configuration.
    ///
    /// # Returns
    ///
    /// - `Result<WsRateLimitEngine, WsRateLimitError>` - Installed engine handle or validation/duplicate error.
    pub fn init(config: WsRateLimitConfig) -> Result<WsRateLimitEngine, WsRateLimitError> {
        let engine: WsRateLimitEngine = WsRateLimitEngine::compile(&config)?;
        GLOBAL_WS_RATELIMIT_ENGINE
            .set(engine.clone())
            .map_err(|_: WsRateLimitEngine| WsRateLimitError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a cloned handle to the globally installed [`WsRateLimitEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<WsRateLimitEngine>` - Active engine handle, or `None`.
    #[must_use]
    #[inline]
    pub fn engine() -> Option<WsRateLimitEngine> {
        GLOBAL_WS_RATELIMIT_ENGINE.get().cloned()
    }

    /// Returns the aggregated [`WsRateLimitStats`] snapshot of the global engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<WsRateLimitStats>` - Global telemetry snapshot, or `None`.
    #[must_use]
    pub fn stats() -> Option<WsRateLimitStats> {
        GLOBAL_WS_RATELIMIT_ENGINE
            .get()
            .map(WsRateLimitEngine::stats)
    }

    /// Reads the per-request [`WsRateLimitSummary`] stored on `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<WsRateLimitSummary>` - Cloned summary if recorded.
    #[must_use]
    pub fn summary(ctx: &Context) -> Option<WsRateLimitSummary> {
        find_summary_ref(ctx).cloned()
    }

    /// Retrieves the active RAII [`WsConnectionGuard`] attached to `ctx` on an admitted upgrade, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<WsConnectionGuard>` - Cloned RAII connection guard handle, or `None`.
    #[must_use]
    pub fn connection_guard(ctx: &Context) -> Option<WsConnectionGuard> {
        find_attr_ref(ctx.get_attributes(), WS_GUARD_MAP_KEY)
            .and_then(|slot: &ArcAnySendSync| slot.downcast_ref::<WsConnectionGuard>().cloned())
    }

    /// Detaches and returns the active RAII [`WsConnectionGuard`] from `ctx` for long-lived WebSocket loops.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<WsConnectionGuard>` - Detached RAII guard, or `None` when absent.
    #[must_use]
    pub fn take_connection_guard(ctx: &mut Context) -> Option<WsConnectionGuard> {
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if attrs.is_empty() {
            return None;
        }
        attrs
            .remove(WS_GUARD_MAP_KEY)
            .and_then(|slot: ArcAnySendSync| slot.downcast_ref::<WsConnectionGuard>().cloned())
    }

    /// Marks the active request manually bypassed so [`WsRateLimitRequestHook`] skips enforcement.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    pub fn bypass_request(ctx: &mut Context) {
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if let Some(slot) = find_attr_ref(attrs, WS_BYPASS_MAP_KEY)
            && let Some(flag) = slot.downcast_ref::<PendingWsBypass>()
        {
            flag.bypassed.store(true, Ordering::Release);
            return;
        }
        let _: Option<ArcAnySendSync> = attrs.insert(
            WS_BYPASS_MAP_KEY.to_owned(),
            Arc::new(PendingWsBypass {
                bypassed: AtomicBool::new(true),
            }),
        );
    }

    /// Convenience helper enforcing frame payload-size, message-rate, and bandwidth quotas using `ctx`'s active guard.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active WebSocket request context carrying a [`WsConnectionGuard`].
    /// - `usize` - Payload size in bytes.
    ///
    /// # Returns
    ///
    /// - `Option<WsFrameDecision>` - Frame quota decision when a guard is attached, or `None`.
    #[must_use]
    pub fn check_frame(ctx: &Context, payload_bytes: usize) -> Option<WsFrameDecision> {
        Self::connection_guard(ctx).map(|guard: WsConnectionGuard| guard.check_frame(payload_bytes))
    }
}

/// Implements [`ServerHook`] for [`WsRateLimitRequestHook`] (`#[request_middleware(-172)]`).
impl ServerHook for WsRateLimitRequestHook {
    /// Constructs a zero-sized request hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous fast path enforcing WebSocket handshake quotas without allocating a future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when unconfigured/non-WS/admitted, or `None` to flush rejection wire.
    #[inline(always)]
    fn try_handle_sync(stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_WS_RATELIMIT_ENGINE.get() else {
            return Some(Status::Continue);
        };
        engine.process_request_sync(stream, ctx)
    }

    /// Asynchronous completion flushing frozen HTTP/1.1 `429`/`403`/`503`/`400` wire bytes or H2/H3 fallback.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` on enforced violation, or `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_WS_RATELIMIT_ENGINE.get() else {
            return Status::Continue;
        };
        engine.process_request_async(stream, ctx).await
    }
}

/// Implements [`ServerHook`] for [`WsRateLimitResponseHook`] (`#[response_middleware(-79)]`).
impl ServerHook for WsRateLimitResponseHook {
    /// Constructs a zero-sized response hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous fast path stamping `X-WS-RateLimit-*` response headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_WS_RATELIMIT_ENGINE.get() {
            engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Asynchronous fallback delegating to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let _: Option<Status> = Self::try_handle_sync(stream, ctx);
        Status::Continue
    }
}
