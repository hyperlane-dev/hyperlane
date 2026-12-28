use super::*;

/// Formats [`MsgPackCodecError`] for diagnostics.
impl Display for MsgPackCodecError {
    /// Writes a human-readable description of the configuration or lifecycle error.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMaxPayload => f.write_str(ERR_INVALID_MAX_PAYLOAD),
            Self::InvalidMaxDepth => f.write_str(ERR_INVALID_MAX_DEPTH),
            Self::InvalidMaxElements => f.write_str(ERR_INVALID_MAX_ELEMENTS),
            Self::InvalidPathRule(path) => write!(f, "{ERR_INVALID_PATH_RULE}{path}"),
            Self::InvalidHeaderValue(val) => write!(f, "{ERR_INVALID_HEADER_VALUE}{val}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Marks [`MsgPackCodecError`] as a standard error type.
impl Error for MsgPackCodecError {}

/// Formats [`MsgPackValidationError`] for diagnostics.
impl Display for MsgPackValidationError {
    /// Writes a human-readable description of the structural or transcoding failure.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPayload => f.write_str(ERR_VAL_EMPTY),
            Self::PayloadTooLarge => f.write_str(ERR_VAL_PAYLOAD_TOO_LARGE),
            Self::UnexpectedEof => f.write_str(ERR_VAL_UNEXPECTED_EOF),
            Self::ReservedFormatByte => f.write_str(ERR_VAL_RESERVED_BYTE),
            Self::InvalidUtf8 => f.write_str(ERR_VAL_INVALID_UTF8),
            Self::MaxDepthExceeded => f.write_str(ERR_VAL_MAX_DEPTH),
            Self::MaxElementsExceeded => f.write_str(ERR_VAL_MAX_ELEMENTS),
            Self::TrailingBytes => f.write_str(ERR_VAL_TRAILING_BYTES),
            Self::ExtTypeDisallowed(code) => write!(f, "{ERR_VAL_EXT_DISALLOWED}{code}"),
            Self::NonStringMapKey => f.write_str(ERR_VAL_NON_STRING_MAP_KEY),
            Self::NonFiniteFloat => f.write_str(ERR_VAL_NON_FINITE_FLOAT),
            Self::InvalidJson => f.write_str(ERR_VAL_INVALID_JSON),
        }
    }
}

/// Marks [`MsgPackValidationError`] as a standard error type.
impl Error for MsgPackValidationError {}

/// Fluent constructors and modifiers for [`MsgPackRouteRule`].
impl MsgPackRouteRule {
    /// Creates a new segment-bounded path-prefix override rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Base route override rule.
    pub fn for_prefix<P>(path_prefix: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            path_prefix: path_prefix.into(),
            mode: None,
            max_payload_bytes: None,
            max_nesting_depth: None,
            ext_policy: None,
            exempt: false,
        }
    }

    /// Creates a route rule exempting `path_prefix` from MessagePack validation and transcoding.
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Exempt route rule.
    pub fn exempt_prefix<P>(path_prefix: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            path_prefix: path_prefix.into(),
            mode: None,
            max_payload_bytes: None,
            max_nesting_depth: None,
            ext_policy: None,
            exempt: true,
        }
    }

    /// Overrides the operating [`MsgPackCodecMode`] for matching routes.
    ///
    /// # Arguments
    ///
    /// - `MsgPackCodecMode` - Mode override.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    pub fn with_mode(mut self, mode: MsgPackCodecMode) -> Self {
        self.set_mode(Some(mode));
        self
    }

    /// Overrides `max_payload_bytes` for matching routes.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum payload size in bytes (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    pub fn with_max_payload_bytes(mut self, bytes: usize) -> Self {
        self.set_max_payload_bytes(Some(bytes));
        self
    }

    /// Overrides `max_nesting_depth` for matching routes.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum nesting depth (`1..=128`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    pub fn with_max_nesting_depth(mut self, depth: usize) -> Self {
        self.set_max_nesting_depth(Some(depth));
        self
    }

    /// Overrides the extension type policy for matching routes.
    ///
    /// # Arguments
    ///
    /// - `MsgPackExtPolicy` - Extension policy override.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    pub fn with_ext_policy(mut self, policy: MsgPackExtPolicy) -> Self {
        self.set_ext_policy(Some(policy));
        self
    }
}

/// Default configuration for [`MsgPackCodecConfig`].
impl Default for MsgPackCodecConfig {
    /// Builds a production-safe default [`MsgPackCodecConfig`] (`ValidateOnly`, `1 MiB`, depth `32`).
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            enabled: true,
            mode: MsgPackCodecMode::ValidateOnly,
            monitor_only: false,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            max_nesting_depth: DEFAULT_MAX_NESTING_DEPTH,
            max_container_elements: DEFAULT_MAX_CONTAINER_ELEMENTS,
            reject_trailing_bytes: true,
            ext_policy: MsgPackExtPolicy::AllowAll,
            enforce_accept_negotiation: false,
            emit_vary_accept: true,
            emit_codec_header: true,
            response_content_type: MIME_APPLICATION_MSGPACK.to_owned(),
            reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
            route_rules: Vec::new(),
        }
    }
}

/// Fluent builder helpers and enterprise presets for [`MsgPackCodecConfig`].
impl MsgPackCodecConfig {
    /// Constructs a [`MsgPackCodecConfig`] from one of the five enterprise [`MsgPackCodecPreset`] profiles.
    ///
    /// # Arguments
    ///
    /// - `MsgPackCodecPreset` - Preset profile selector.
    ///
    /// # Returns
    ///
    /// - `Self` - Pre-configured enterprise configuration.
    pub fn from_preset(preset: MsgPackCodecPreset) -> Self {
        match preset {
            MsgPackCodecPreset::StrictRpc => Self::strict_rpc(),
            MsgPackCodecPreset::ApiBridge => Self::api_bridge(),
            MsgPackCodecPreset::LowLatencyTelemetry => Self::low_latency_telemetry(),
            MsgPackCodecPreset::PassthroughValidate => Self::passthrough_validate(),
            MsgPackCodecPreset::MonitorAudit => Self::monitor_audit(),
        }
    }

    /// Preset #1: Strict binary RPC mode requiring MessagePack requests, rejecting all `ext` types and incompatible `Accept` headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Strict RPC configuration.
    pub fn strict_rpc() -> Self {
        Self::default()
            .with_mode(MsgPackCodecMode::RequireMsgPack)
            .with_ext_policy(MsgPackExtPolicy::RejectAll)
            .with_enforce_accept_negotiation(true)
            .with_route_rule(MsgPackRouteRule::exempt_prefix(PRESET_HEALTHZ_PREFIX))
    }

    /// Preset #2: Bidirectional JSON <-> MessagePack API bridge with `Vary: Accept` and `X-MsgPack-Codec` stamping.
    ///
    /// # Returns
    ///
    /// - `Self` - API bridge configuration.
    pub fn api_bridge() -> Self {
        Self::default()
            .with_mode(MsgPackCodecMode::BridgeTranscode)
            .with_emit_vary_accept(true)
            .with_emit_codec_header(true)
            .with_route_rule(MsgPackRouteRule::exempt_prefix(PRESET_HEALTHZ_PREFIX))
    }

    /// Preset #3: High-throughput telemetry ingestion with tight depth/element bounds and `ext` timestamp allowance.
    ///
    /// # Returns
    ///
    /// - `Self` - Low-latency telemetry configuration.
    pub fn low_latency_telemetry() -> Self {
        Self::default()
            .with_mode(MsgPackCodecMode::ValidateOnly)
            .with_max_payload_bytes(256 * 1024)
            .with_max_nesting_depth(16)
            .with_max_container_elements(4096)
            .with_ext_policy(MsgPackExtPolicy::AllowList(vec![-1]))
            .with_emit_vary_accept(false)
            .with_emit_codec_header(false)
    }

    /// Preset #4: Safe passthrough validation rejecting malformed MessagePack payloads while leaving JSON/other media untouched.
    ///
    /// # Returns
    ///
    /// - `Self` - Passthrough validation configuration.
    pub fn passthrough_validate() -> Self {
        Self::default()
            .with_mode(MsgPackCodecMode::ValidateOnly)
            .with_reject_trailing_bytes(true)
            .with_emit_vary_accept(false)
    }

    /// Preset #5: Non-blocking `monitor_only` audit mode logging structural violations without rejecting or mutating requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Monitor audit configuration.
    pub fn monitor_audit() -> Self {
        Self::default()
            .with_mode(MsgPackCodecMode::RequireMsgPack)
            .with_monitor_only(true)
            .with_ext_policy(MsgPackExtPolicy::RejectAll)
    }

    /// Enables or disables codec middleware execution.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to enable, `false` to bypass.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Sets the operating [`MsgPackCodecMode`].
    ///
    /// # Arguments
    ///
    /// - `MsgPackCodecMode` - Desired mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: MsgPackCodecMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Enables or disables non-blocking `monitor_only` audit mode.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to audit without rejecting traffic.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        self.set_monitor_only(monitor_only);
        self
    }

    /// Sets the maximum accepted payload size in bytes (`>= 1`).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum payload bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_payload_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_payload_bytes(max_bytes);
        self
    }

    /// Sets the maximum container nesting depth (`1..=128`).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum nesting depth.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_nesting_depth(mut self, max_depth: usize) -> Self {
        self.set_max_nesting_depth(max_depth);
        self
    }

    /// Sets the maximum total elements/entries permitted across one payload (`>= 1`).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum container element budget.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_container_elements(mut self, max_elements: usize) -> Self {
        self.set_max_container_elements(max_elements);
        self
    }

    /// Enables or disables strict rejection of unread trailing bytes after the root MessagePack value.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to reject trailing bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_trailing_bytes(mut self, reject: bool) -> Self {
        self.set_reject_trailing_bytes(reject);
        self
    }

    /// Sets the [`MsgPackExtPolicy`] governing `ext`/`fixext` type codes.
    ///
    /// # Arguments
    ///
    /// - `MsgPackExtPolicy` - Extension type policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_ext_policy(mut self, policy: MsgPackExtPolicy) -> Self {
        self.set_ext_policy(policy);
        self
    }

    /// Enables or disables strict `406 Not Acceptable` enforcement when `Accept` excludes MessagePack.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to reject unacceptable `Accept` headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_enforce_accept_negotiation(mut self, enforce: bool) -> Self {
        self.set_enforce_accept_negotiation(enforce);
        self
    }

    /// Enables or disables `Vary: Accept` header merging on responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to merge `Vary: Accept`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_vary_accept(mut self, emit: bool) -> Self {
        self.set_emit_vary_accept(emit);
        self
    }

    /// Enables or disables `X-MsgPack-Codec` diagnostic header emission.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to stamp `X-MsgPack-Codec`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_codec_header(mut self, emit: bool) -> Self {
        self.set_emit_codec_header(emit);
        self
    }

    /// Sets the canonical `Content-Type` header emitted on outbound transcoded MessagePack responses.
    ///
    /// # Arguments
    ///
    /// - `S` - Valid HTTP `Content-Type` header value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_response_content_type<S>(mut self, content_type: S) -> Self
    where
        S: Into<String>,
    {
        self.set_response_content_type(content_type.into());
        self
    }

    /// Sets the `Content-Type` header emitted on frozen rejection responses.
    ///
    /// # Arguments
    ///
    /// - `S` - Valid HTTP `Content-Type` header value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_content_type<S>(mut self, content_type: S) -> Self
    where
        S: Into<String>,
    {
        self.set_reject_content_type(content_type.into());
        self
    }

    /// Appends one segment-bounded [`MsgPackRouteRule`] override.
    ///
    /// # Arguments
    ///
    /// - `MsgPackRouteRule` - Route override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_route_rule(mut self, rule: MsgPackRouteRule) -> Self {
        self.get_mut_route_rules().push(rule);
        self
    }
}

/// Core compiled MessagePack codec, validator, negotiator, and bidirectional transcoder implementation.
impl MsgPackCodecEngine {
    /// Validates and compiles `config` into an immutable zero-dependency [`MsgPackCodecEngine`].
    ///
    /// # Arguments
    ///
    /// - `MsgPackCodecConfig` - Declarative codec configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, MsgPackCodecError>` - Compiled engine or validation error.
    pub fn compile(config: MsgPackCodecConfig) -> Result<Self, MsgPackCodecError> {
        let max_payload_bytes: usize = config.get_max_payload_bytes();
        if max_payload_bytes == 0 {
            return Err(MsgPackCodecError::InvalidMaxPayload);
        }
        let max_nesting_depth: usize = config.get_max_nesting_depth();
        if max_nesting_depth == 0 || max_nesting_depth > MAX_ALLOWED_NESTING_DEPTH {
            return Err(MsgPackCodecError::InvalidMaxDepth);
        }
        let max_container_elements: usize = config.get_max_container_elements();
        if max_container_elements == 0 {
            return Err(MsgPackCodecError::InvalidMaxElements);
        }
        let response_ct: &str = config.get_response_content_type().as_str();
        if !is_valid_header_value(response_ct) {
            return Err(MsgPackCodecError::InvalidHeaderValue(
                response_ct.to_owned(),
            ));
        }
        let reject_ct: &str = config.get_reject_content_type().as_str();
        if !is_valid_header_value(reject_ct) {
            return Err(MsgPackCodecError::InvalidHeaderValue(reject_ct.to_owned()));
        }
        let mut compiled_rules: Vec<CompiledRouteRule> =
            Vec::with_capacity(config.get_route_rules().len());
        for rule in config.get_route_rules() {
            let norm: String = normalize_route_prefix(rule.get_path_prefix().as_str())?;
            if let Some(mp) = rule.get_max_payload_bytes()
                && mp == 0
            {
                return Err(MsgPackCodecError::InvalidMaxPayload);
            }
            if let Some(md) = rule.get_max_nesting_depth()
                && (md == 0 || md > MAX_ALLOWED_NESTING_DEPTH)
            {
                return Err(MsgPackCodecError::InvalidMaxDepth);
            }
            compiled_rules.push(CompiledRouteRule {
                path_prefix: norm.into_boxed_str(),
                mode: rule.get_mode(),
                max_payload_bytes: rule.get_max_payload_bytes(),
                max_nesting_depth: rule.get_max_nesting_depth(),
                ext_policy: rule.ext_policy.as_ref().map(compile_ext_policy),
                exempt: rule.get_exempt(),
            });
        }
        compiled_rules.sort_by(|a: &CompiledRouteRule, b: &CompiledRouteRule| {
            b.path_prefix.len().cmp(&a.path_prefix.len())
        });
        let mut route_has_root: bool = false;
        let mut route_min_len: usize = usize::MAX;
        for rule in &compiled_rules {
            let len: usize = rule.path_prefix.len();
            if len <= 1 {
                route_has_root = true;
            } else if len < route_min_len {
                route_min_len = len;
            }
        }
        let mut route_mask: [u64; 4] = [0u64; 4];
        for rule in &compiled_rules {
            let bytes: &[u8] = rule.path_prefix.as_bytes();
            if bytes.len() > 1 {
                let bit: usize = path_mix_bit(bytes, route_min_len);
                route_mask[bit >> 6] |= 1u64 << (bit & 63);
            }
        }
        let emit_vary_accept: bool = config.get_emit_vary_accept();
        let emit_codec_header: bool = config.get_emit_codec_header();
        let wire_400_full: Box<[u8]> = build_frozen_reject_wire(
            RejectKind::BadRequest,
            reject_ct,
            emit_vary_accept,
            emit_codec_header,
            false,
        );
        let wire_400_head: Box<[u8]> = build_frozen_reject_wire(
            RejectKind::BadRequest,
            reject_ct,
            emit_vary_accept,
            emit_codec_header,
            true,
        );
        let wire_406_full: Box<[u8]> = build_frozen_reject_wire(
            RejectKind::NotAcceptable,
            reject_ct,
            emit_vary_accept,
            emit_codec_header,
            false,
        );
        let wire_406_head: Box<[u8]> = build_frozen_reject_wire(
            RejectKind::NotAcceptable,
            reject_ct,
            emit_vary_accept,
            emit_codec_header,
            true,
        );
        let wire_413_full: Box<[u8]> = build_frozen_reject_wire(
            RejectKind::PayloadTooLarge,
            reject_ct,
            emit_vary_accept,
            emit_codec_header,
            false,
        );
        let wire_413_head: Box<[u8]> = build_frozen_reject_wire(
            RejectKind::PayloadTooLarge,
            reject_ct,
            emit_vary_accept,
            emit_codec_header,
            true,
        );
        let wire_415_full: Box<[u8]> = build_frozen_reject_wire(
            RejectKind::UnsupportedMediaType,
            reject_ct,
            emit_vary_accept,
            emit_codec_header,
            false,
        );
        let wire_415_head: Box<[u8]> = build_frozen_reject_wire(
            RejectKind::UnsupportedMediaType,
            reject_ct,
            emit_vary_accept,
            emit_codec_header,
            true,
        );
        let telemetry: Box<TelemetryStripeArray> =
            Box::new(from_fn(|_: usize| MsgPackTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(MsgPackCodecEngineInner {
                enabled: config.get_enabled(),
                mode: config.get_mode(),
                monitor_only: config.get_monitor_only(),
                max_payload_bytes,
                max_nesting_depth,
                max_container_elements,
                reject_trailing_bytes: config.get_reject_trailing_bytes(),
                ext_policy: compile_ext_policy(config.get_ext_policy()),
                enforce_accept_negotiation: config.get_enforce_accept_negotiation(),
                emit_vary_accept,
                emit_codec_header,
                response_content_type: response_ct.into(),
                reject_content_type: reject_ct.into(),
                route_rules: compiled_rules.into_boxed_slice(),
                route_mask,
                route_min_len,
                route_has_root,
                wire_400_full,
                wire_400_head,
                wire_406_full,
                wire_406_head,
                wire_413_full,
                wire_413_head,
                wire_415_full,
                wire_415_head,
                telemetry,
            }),
        })
    }

    /// Returns the calling thread's dedicated cache-line-aligned telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&MsgPackTelemetryStripe` - Active atomic stripe.
    #[inline(always)]
    pub(crate) fn stripe(&self) -> &MsgPackTelemetryStripe {
        let Self { inner } = self;
        &inner.telemetry[current_telemetry_stripe()]
    }

    /// Resolves effective `(mode, max_payload, max_depth, ext_policy, exempt)` for `path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming HTTP request path.
    ///
    /// # Returns
    ///
    /// - `EffectivePolicy` - Effective per-request policy tuple.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn resolve_policy(&self, path: &str) -> EffectivePolicy {
        let Self { inner } = self;
        if !inner.route_rules.is_empty() {
            let bytes: &[u8] = path.as_bytes();
            let may_match: bool = inner.route_has_root
                || (bytes.len() >= inner.route_min_len && {
                    let bit: usize = path_mix_bit(bytes, inner.route_min_len);
                    (inner.route_mask[bit >> 6] & (1u64 << (bit & 63))) != 0
                });
            if may_match {
                for rule in inner.route_rules.iter() {
                    if matches_segment_prefix(path, &rule.path_prefix) {
                        return (
                            rule.mode.unwrap_or(inner.mode),
                            rule.max_payload_bytes.unwrap_or(inner.max_payload_bytes),
                            rule.max_nesting_depth.unwrap_or(inner.max_nesting_depth),
                            rule.ext_policy.unwrap_or(inner.ext_policy),
                            rule.exempt,
                        );
                    }
                }
            }
        }
        (
            inner.mode,
            inner.max_payload_bytes,
            inner.max_nesting_depth,
            inner.ext_policy,
            false,
        )
    }

    /// Validates raw MessagePack bytes against this engine's configured DoS and spec rules without DOM allocation.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Candidate MessagePack payload bytes.
    ///
    /// # Returns
    ///
    /// - `Result<MsgPackStats, MsgPackValidationError>` - Structural statistics or validation error.
    pub fn validate(&self, input: &[u8]) -> Result<MsgPackStats, MsgPackValidationError> {
        let Self { inner } = self;
        decode_msgpack_stream(
            input,
            inner.max_payload_bytes,
            inner.max_nesting_depth,
            inner.max_container_elements,
            inner.reject_trailing_bytes,
            inner.ext_policy,
            None,
        )
    }

    /// Validates and transcodes a MessagePack payload directly into compact UTF-8 JSON bytes.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Candidate MessagePack payload bytes.
    ///
    /// # Returns
    ///
    /// - `Result<Vec<u8>, MsgPackValidationError>` - Compact UTF-8 JSON bytes or validation error.
    pub fn msgpack_to_json(&self, input: &[u8]) -> Result<Vec<u8>, MsgPackValidationError> {
        let Self { inner } = self;
        let mut out: Vec<u8> =
            Vec::with_capacity(input.len().saturating_mul(2).min(inner.max_payload_bytes));
        let _: MsgPackStats = decode_msgpack_stream(
            input,
            inner.max_payload_bytes,
            inner.max_nesting_depth,
            inner.max_container_elements,
            inner.reject_trailing_bytes,
            inner.ext_policy,
            Some(&mut out),
        )?;
        Ok(out)
    }

    /// Transcodes a UTF-8 JSON payload into canonical shortest-form MessagePack bytes.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Candidate UTF-8 JSON payload bytes.
    ///
    /// # Returns
    ///
    /// - `Result<Vec<u8>, MsgPackValidationError>` - Canonical MessagePack bytes or validation error.
    pub fn json_to_msgpack(&self, input: &[u8]) -> Result<Vec<u8>, MsgPackValidationError> {
        let Self { inner } = self;
        transcode_json_to_msgpack(
            input,
            inner.max_payload_bytes,
            inner.max_nesting_depth,
            inner.max_container_elements,
        )
    }

    /// Evaluates an HTTP [`Request`]'s `Accept` header using zero-alloc fixed-point `q`-value negotiation.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `MsgPackAcceptPreference` - Negotiated client preference.
    #[inline]
    pub fn negotiate_accept(&self, request: &Request) -> MsgPackAcceptPreference {
        match find_req_header_vals(request.get_headers(), HEADER_ACCEPT_LOWER) {
            Some(vals) => negotiate_accept_values(vals),
            None => MsgPackAcceptPreference::Default,
        }
    }

    /// Records a request rejection (or `monitor_only` violation) into telemetry and context summary.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `RejectKind` - HTTP rejection class (`400`/`406`/`413`/`415`).
    /// - `MsgPackAcceptPreference` - Negotiated `Accept` preference.
    /// - `bool` - Whether the request carried MessagePack `Content-Type`.
    /// - `usize` - Input body byte length.
    /// - `Option<MsgPackValidationError>` - Optional validation error detail.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` in `monitor_only` mode, or `None` when rejecting.
    #[cold]
    #[inline(never)]
    fn handle_reject_or_monitor(
        &self,
        ctx: &mut Context,
        kind: RejectKind,
        accept_pref: MsgPackAcceptPreference,
        request_was_msgpack: bool,
        input_bytes: usize,
        err: Option<MsgPackValidationError>,
    ) -> Option<Status> {
        let Self { inner } = self;
        let stripe: &MsgPackTelemetryStripe = self.stripe();
        if inner.monitor_only {
            stripe
                .monitor_violations_total
                .fetch_add(1, Ordering::Relaxed);
            with_summary_slot_mut(ctx, &mut |slot: &mut MsgPackCodecSummary| {
                slot.decision = MsgPackCodecDecision::MonitorViolation;
                slot.accept_preference = accept_pref;
                slot.request_was_msgpack = request_was_msgpack;
                slot.request_transcoded = false;
                slot.response_transcoded = false;
                slot.input_bytes = input_bytes;
                slot.output_bytes = 0;
                slot.max_depth = 0;
                slot.element_count = 0;
                slot.validation_error = err;
            });
            return Some(Status::Continue);
        }
        let decision: MsgPackCodecDecision = match kind {
            RejectKind::BadRequest => {
                stripe.rejected_400_total.fetch_add(1, Ordering::Relaxed);
                MsgPackCodecDecision::RejectedBadRequest
            }
            RejectKind::NotAcceptable => {
                stripe.rejected_406_total.fetch_add(1, Ordering::Relaxed);
                MsgPackCodecDecision::RejectedNotAcceptable
            }
            RejectKind::PayloadTooLarge => {
                stripe.rejected_413_total.fetch_add(1, Ordering::Relaxed);
                MsgPackCodecDecision::RejectedPayloadTooLarge
            }
            RejectKind::UnsupportedMediaType => {
                stripe.rejected_415_total.fetch_add(1, Ordering::Relaxed);
                MsgPackCodecDecision::RejectedUnsupportedMediaType
            }
        };
        with_summary_slot_mut(ctx, &mut |slot: &mut MsgPackCodecSummary| {
            slot.decision = decision;
            slot.accept_preference = accept_pref;
            slot.request_was_msgpack = request_was_msgpack;
            slot.request_transcoded = false;
            slot.response_transcoded = false;
            slot.input_bytes = input_bytes;
            slot.output_bytes = 0;
            slot.max_depth = 0;
            slot.element_count = 0;
            slot.validation_error = err;
        });
        put_pending_reject(ctx, kind);
        None
    }

    /// Synchronously evaluates an incoming request (validation, negotiation, and optional MsgPack -> JSON transcoding).
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when handled synchronously, or `None` when sending a rejection wire frame.
    #[inline]
    pub fn evaluate_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Self { inner } = self;
        let stripe: &MsgPackTelemetryStripe = self.stripe();
        stripe.requests_total.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            stripe.bypassed_total.fetch_add(1, Ordering::Relaxed);
            with_summary_slot_mut(ctx, &mut |slot: &mut MsgPackCodecSummary| {
                *slot = MsgPackCodecSummary {
                    decision: MsgPackCodecDecision::Bypassed,
                    ..MsgPackCodecSummary::default()
                };
            });
            return Some(Status::Continue);
        }
        let req: &Request = ctx.get_request();
        let (mode, max_payload, max_depth, ext_policy, exempt): EffectivePolicy =
            self.resolve_policy(req.get_path().as_str());
        if exempt {
            stripe.bypassed_total.fetch_add(1, Ordering::Relaxed);
            with_summary_slot_mut(ctx, &mut |slot: &mut MsgPackCodecSummary| {
                *slot = MsgPackCodecSummary {
                    decision: MsgPackCodecDecision::Bypassed,
                    ..MsgPackCodecSummary::default()
                };
            });
            return Some(Status::Continue);
        }
        let accept_pref: MsgPackAcceptPreference = self.negotiate_accept(req);
        if inner.enforce_accept_negotiation
            && mode == MsgPackCodecMode::RequireMsgPack
            && accept_pref == MsgPackAcceptPreference::NotAcceptable
        {
            return self.handle_reject_or_monitor(
                ctx,
                RejectKind::NotAcceptable,
                accept_pref,
                false,
                req.get_body().len(),
                None,
            );
        }
        let ct_kind: MediaKind = find_req_header_vals(req.get_headers(), CONTENT_TYPE)
            .and_then(|vals: &VecDeque<String>| vals.back())
            .map_or(MediaKind::Other, |v: &String| {
                classify_content_type(v.as_str())
            });
        let body_len: usize = req.get_body().len();
        let is_mutating_body: bool =
            body_len > 0 || matches!(req.get_method(), Method::Post | Method::Put | Method::Patch);
        if ct_kind != MediaKind::MsgPack {
            if mode == MsgPackCodecMode::RequireMsgPack && is_mutating_body {
                return self.handle_reject_or_monitor(
                    ctx,
                    RejectKind::UnsupportedMediaType,
                    accept_pref,
                    false,
                    body_len,
                    None,
                );
            }
            stripe.bypassed_total.fetch_add(1, Ordering::Relaxed);
            with_summary_slot_mut(ctx, &mut |slot: &mut MsgPackCodecSummary| {
                slot.decision = MsgPackCodecDecision::Passthrough;
                slot.accept_preference = accept_pref;
                slot.request_was_msgpack = false;
                slot.request_transcoded = false;
                slot.response_transcoded = false;
                slot.input_bytes = body_len;
                slot.output_bytes = 0;
                slot.max_depth = 0;
                slot.element_count = 0;
                slot.validation_error = None;
            });
            return Some(Status::Continue);
        }
        let transcode_in: bool = mode == MsgPackCodecMode::BridgeTranscode && !inner.monitor_only;
        let mut json_buf: Vec<u8> = if transcode_in {
            Vec::with_capacity(body_len.saturating_mul(2).min(max_payload))
        } else {
            Vec::new()
        };
        let decode_res: Result<MsgPackStats, MsgPackValidationError> = decode_msgpack_stream(
            req.get_body().as_slice(),
            max_payload,
            max_depth,
            inner.max_container_elements,
            inner.reject_trailing_bytes,
            ext_policy,
            transcode_in.then_some(&mut json_buf),
        );
        match decode_res {
            Ok(stats) => {
                stripe.validated_total.fetch_add(1, Ordering::Relaxed);
                stripe
                    .bytes_in_total
                    .fetch_add(stats.byte_len as u64, Ordering::Relaxed);
                if transcode_in {
                    let out_len: usize = json_buf.len();
                    stripe
                        .transcoded_requests_total
                        .fetch_add(1, Ordering::Relaxed);
                    stripe
                        .bytes_out_total
                        .fetch_add(out_len as u64, Ordering::Relaxed);
                    let req_mut: &mut Request = ctx.get_mut_request();
                    req_mut.set_body(json_buf);
                    let mut len_buf: [MaybeUninit<u8>; INT_STACK_BUF_LEN] =
                        [const { MaybeUninit::uninit() }; INT_STACK_BUF_LEN];
                    let len_str: &str = format_usize_stack(out_len, &mut len_buf);
                    upsert_req_header(
                        req_mut.get_mut_headers(),
                        CONTENT_TYPE,
                        MIME_APPLICATION_JSON,
                    );
                    upsert_req_header(req_mut.get_mut_headers(), CONTENT_LENGTH, len_str);
                    with_summary_slot_mut(ctx, &mut |slot: &mut MsgPackCodecSummary| {
                        slot.decision = MsgPackCodecDecision::TranscodedRequest;
                        slot.accept_preference = accept_pref;
                        slot.request_was_msgpack = true;
                        slot.request_transcoded = true;
                        slot.response_transcoded = false;
                        slot.input_bytes = stats.byte_len;
                        slot.output_bytes = out_len;
                        slot.max_depth = stats.max_depth;
                        slot.element_count = stats.element_count;
                        slot.validation_error = None;
                    });
                } else {
                    with_summary_slot_mut(ctx, &mut |slot: &mut MsgPackCodecSummary| {
                        slot.decision = MsgPackCodecDecision::Validated;
                        slot.accept_preference = accept_pref;
                        slot.request_was_msgpack = true;
                        slot.request_transcoded = false;
                        slot.response_transcoded = false;
                        slot.input_bytes = stats.byte_len;
                        slot.output_bytes = 0;
                        slot.max_depth = stats.max_depth;
                        slot.element_count = stats.element_count;
                        slot.validation_error = None;
                    });
                }
                Some(Status::Continue)
            }
            Err(err) => {
                let kind: RejectKind = if err == MsgPackValidationError::PayloadTooLarge {
                    RejectKind::PayloadTooLarge
                } else {
                    RejectKind::BadRequest
                };
                self.handle_reject_or_monitor(ctx, kind, accept_pref, true, body_len, Some(err))
            }
        }
    }

    /// Transmits a frozen HTTP/1.1 `400`/`406`/`413`/`415` wire response (full or `HEAD`) or H2/H3 fallback.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    /// - `RejectKind` - Rejection class to transmit.
    pub(crate) async fn send_reject_response(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        kind: RejectKind,
    ) {
        let Self { inner } = self;
        let is_head: bool = ctx.get_request().get_method().is_head();
        let is_h1: bool = matches!(
            ctx.get_request().get_version(),
            HttpVersion::Http1_1 | HttpVersion::Http1_0
        );
        if is_h1 {
            let wire: &[u8] = match (kind, is_head) {
                (RejectKind::BadRequest, false) => &inner.wire_400_full,
                (RejectKind::BadRequest, true) => &inner.wire_400_head,
                (RejectKind::NotAcceptable, false) => &inner.wire_406_full,
                (RejectKind::NotAcceptable, true) => &inner.wire_406_head,
                (RejectKind::PayloadTooLarge, false) => &inner.wire_413_full,
                (RejectKind::PayloadTooLarge, true) => &inner.wire_413_head,
                (RejectKind::UnsupportedMediaType, false) => &inner.wire_415_full,
                (RejectKind::UnsupportedMediaType, true) => &inner.wire_415_head,
            };
            ctx.get_mut_response()
                .set_status_code(reject_http_status(kind).code());
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let body: &[u8] = reject_body_bytes(kind);
        let resp: &mut Response = ctx.get_mut_response();
        resp.set_status_code(reject_http_status(kind).code())
            .set_header(CONTENT_TYPE, &*inner.reject_content_type);
        if inner.emit_vary_accept {
            merge_vary_accept(resp);
        }
        if inner.emit_codec_header {
            upsert_resp_header(
                resp.get_mut_headers(),
                HEADER_MSGPACK_CODEC,
                CODEC_STATUS_REJECTED,
            );
        }
        if is_head {
            resp.set_body(&[] as &[u8]);
            let _: Result<(), ResponseError> =
                stream.try_send_response_head(ctx.get_mut_response()).await;
        } else {
            resp.set_body(body);
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        }
    }

    /// Executes async request handling, transmitting any deferred rejection or running sync evaluation.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after transmitting a rejection, or `Status::Continue`.
    pub async fn handle_request(&self, stream: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(kind) = take_pending_reject(ctx) {
            self.send_reject_response(stream, ctx, kind).await;
            return Status::Reject;
        }
        match self.evaluate_request_sync(ctx) {
            Some(status) => status,
            None => {
                let kind: RejectKind = take_pending_reject(ctx).unwrap_or(RejectKind::BadRequest);
                self.send_reject_response(stream, ctx, kind).await;
                Status::Reject
            }
        }
    }

    /// Synchronously applies outbound JSON -> MessagePack transcoding, `Vary: Accept`, and `X-MsgPack-Codec` headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    #[inline]
    pub fn apply_response(&self, ctx: &mut Context) -> Status {
        let Self { inner } = self;
        if !inner.enabled {
            return Status::Continue;
        }
        let path: &str = ctx.get_request().get_path().as_str();
        let (mode, max_payload, max_depth, _, exempt): EffectivePolicy = self.resolve_policy(path);
        if exempt {
            if inner.emit_codec_header {
                upsert_resp_header(
                    ctx.get_mut_response().get_mut_headers(),
                    HEADER_MSGPACK_CODEC,
                    CODEC_STATUS_BYPASS,
                );
            }
            return Status::Continue;
        }
        let (prev_decision, accept_pref, req_transcoded): (
            MsgPackCodecDecision,
            MsgPackAcceptPreference,
            bool,
        ) = match find_summary_ref(ctx) {
            Some(s) => (s.decision, s.accept_preference, s.request_transcoded),
            None => (
                MsgPackCodecDecision::Passthrough,
                self.negotiate_accept(ctx.get_request()),
                false,
            ),
        };
        let mut final_decision: MsgPackCodecDecision = prev_decision;
        let should_transcode_resp: bool = mode == MsgPackCodecMode::BridgeTranscode
            && !inner.monitor_only
            && accept_pref == MsgPackAcceptPreference::PreferMsgPack
            && !ctx.get_response().get_body().is_empty()
            && find_resp_header_back(ctx.get_response().get_headers(), CONTENT_TYPE)
                .is_some_and(|ct: &str| classify_content_type(ct) == MediaKind::Json);
        if should_transcode_resp {
            let json_body: &[u8] = ctx.get_response().get_body().as_slice();
            if let Ok(encoded) = transcode_json_to_msgpack(
                json_body,
                max_payload,
                max_depth,
                inner.max_container_elements,
            ) {
                let out_len: usize = encoded.len();
                let stripe: &MsgPackTelemetryStripe = self.stripe();
                stripe
                    .transcoded_responses_total
                    .fetch_add(1, Ordering::Relaxed);
                stripe
                    .bytes_out_total
                    .fetch_add(out_len as u64, Ordering::Relaxed);
                let resp_mut: &mut Response = ctx.get_mut_response();
                resp_mut.set_body(encoded);
                let mut len_buf: [MaybeUninit<u8>; INT_STACK_BUF_LEN] =
                    [const { MaybeUninit::uninit() }; INT_STACK_BUF_LEN];
                let len_str: &str = format_usize_stack(out_len, &mut len_buf);
                upsert_resp_header(
                    resp_mut.get_mut_headers(),
                    CONTENT_TYPE,
                    &inner.response_content_type,
                );
                upsert_resp_header(resp_mut.get_mut_headers(), CONTENT_LENGTH, len_str);
                final_decision = if req_transcoded {
                    MsgPackCodecDecision::TranscodedBoth
                } else {
                    MsgPackCodecDecision::TranscodedResponse
                };
                with_summary_slot_mut(ctx, &mut |slot: &mut MsgPackCodecSummary| {
                    slot.decision = final_decision;
                    slot.response_transcoded = true;
                    slot.output_bytes = out_len;
                });
            }
        }
        if inner.emit_vary_accept {
            merge_vary_accept(ctx.get_mut_response());
        }
        if inner.emit_codec_header {
            upsert_resp_header(
                ctx.get_mut_response().get_mut_headers(),
                HEADER_MSGPACK_CODEC,
                codec_status_label(final_decision),
            );
        }
        Status::Continue
    }

    /// Aggregates all 32 cache-line-aligned atomic telemetry stripes into a [`MsgPackMetricsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `MsgPackMetricsSnapshot` - Aggregated telemetry counters.
    pub fn metrics(&self) -> MsgPackMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: MsgPackMetricsSnapshot = MsgPackMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.requests_total += stripe.requests_total.load(Ordering::Relaxed);
            snap.validated_total += stripe.validated_total.load(Ordering::Relaxed);
            snap.transcoded_requests_total +=
                stripe.transcoded_requests_total.load(Ordering::Relaxed);
            snap.transcoded_responses_total +=
                stripe.transcoded_responses_total.load(Ordering::Relaxed);
            snap.bypassed_total += stripe.bypassed_total.load(Ordering::Relaxed);
            snap.rejected_400_total += stripe.rejected_400_total.load(Ordering::Relaxed);
            snap.rejected_406_total += stripe.rejected_406_total.load(Ordering::Relaxed);
            snap.rejected_413_total += stripe.rejected_413_total.load(Ordering::Relaxed);
            snap.rejected_415_total += stripe.rejected_415_total.load(Ordering::Relaxed);
            snap.monitor_violations_total +=
                stripe.monitor_violations_total.load(Ordering::Relaxed);
            snap.bytes_in_total += stripe.bytes_in_total.load(Ordering::Relaxed);
            snap.bytes_out_total += stripe.bytes_out_total.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 cache-line-aligned atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.requests_total.store(0, Ordering::Relaxed);
            stripe.validated_total.store(0, Ordering::Relaxed);
            stripe.transcoded_requests_total.store(0, Ordering::Relaxed);
            stripe
                .transcoded_responses_total
                .store(0, Ordering::Relaxed);
            stripe.bypassed_total.store(0, Ordering::Relaxed);
            stripe.rejected_400_total.store(0, Ordering::Relaxed);
            stripe.rejected_406_total.store(0, Ordering::Relaxed);
            stripe.rejected_413_total.store(0, Ordering::Relaxed);
            stripe.rejected_415_total.store(0, Ordering::Relaxed);
            stripe.monitor_violations_total.store(0, Ordering::Relaxed);
            stripe.bytes_in_total.store(0, Ordering::Relaxed);
            stripe.bytes_out_total.store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle controller and [`Context`] helper facade for [`MsgPackCodecPlugin`].
impl MsgPackCodecPlugin {
    /// Compiles and installs `config` into `slot` once.
    ///
    /// # Arguments
    ///
    /// - `&'a OnceLock<MsgPackCodecEngine>` - Target singleton storage slot.
    /// - `MsgPackCodecConfig` - Declarative codec configuration.
    ///
    /// # Returns
    ///
    /// - `Result<&'a MsgPackCodecEngine, MsgPackCodecError>` - Installed engine reference or error.
    pub(crate) fn init_in<'a>(
        slot: &'a OnceLock<MsgPackCodecEngine>,
        config: MsgPackCodecConfig,
    ) -> Result<&'a MsgPackCodecEngine, MsgPackCodecError> {
        let engine: MsgPackCodecEngine = MsgPackCodecEngine::compile(config)?;
        let mut initialized_here: bool = false;
        let installed: &'a MsgPackCodecEngine = slot.get_or_init(|| {
            initialized_here = true;
            engine
        });
        if !initialized_here {
            return Err(MsgPackCodecError::AlreadyInitialized);
        }
        Ok(installed)
    }

    /// Compiles and installs the global [`MsgPackCodecEngine`] once before server startup.
    ///
    /// # Arguments
    ///
    /// - `MsgPackCodecConfig` - Declarative codec configuration.
    ///
    /// # Returns
    ///
    /// - `Result<&'static MsgPackCodecEngine, MsgPackCodecError>` - Installed global engine or error.
    pub fn init(
        config: MsgPackCodecConfig,
    ) -> Result<&'static MsgPackCodecEngine, MsgPackCodecError> {
        Self::init_in(&GLOBAL_ENGINE, config)
    }

    /// Returns a reference to the globally installed [`MsgPackCodecEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static MsgPackCodecEngine>` - Installed engine reference, or `None`.
    #[inline(always)]
    pub fn engine() -> Option<&'static MsgPackCodecEngine> {
        GLOBAL_ENGINE.get()
    }

    /// Reports whether [`MsgPackCodecPlugin::init`] has installed a global engine.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when initialized.
    #[inline(always)]
    pub fn is_initialized() -> bool {
        GLOBAL_ENGINE.get().is_some()
    }

    /// Reads a cloned [`MsgPackCodecSummary`] attached to `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<MsgPackCodecSummary>` - Recorded codec evaluation summary, if present.
    #[inline]
    pub fn summary(ctx: &Context) -> Option<MsgPackCodecSummary> {
        find_summary_ref(ctx).cloned()
    }

    /// Returns the aggregated telemetry snapshot from the global [`MsgPackCodecEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<MsgPackMetricsSnapshot>` - Telemetry snapshot, or `None` when uninitialized.
    #[inline]
    pub fn metrics() -> Option<MsgPackMetricsSnapshot> {
        GLOBAL_ENGINE.get().map(MsgPackCodecEngine::metrics)
    }
}

/// Implements [`ServerHook`] for [`MsgPackCodecRequestHook`] (`#[request_middleware(-175)]`).
impl ServerHook for MsgPackCodecRequestHook {
    /// Constructs a per-request [`MsgPackCodecRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous request fast path validating/transcoding MessagePack payloads inline.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when handled synchronously, or `None` to transmit a rejection wire frame.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Some(Status::Continue);
        };
        engine.evaluate_request_sync(ctx)
    }

    /// Transmits deferred frozen `400`/`406`/`413`/`415` responses or handles direct async invocations.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending a rejection, or `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Status::Continue;
        };
        engine.handle_request(stream, ctx).await
    }
}

/// Implements [`ServerHook`] for [`MsgPackCodecResponseHook`] (`#[response_middleware(-83)]`).
impl ServerHook for MsgPackCodecResponseHook {
    /// Constructs a per-response [`MsgPackCodecResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous response hook transcoding outbound JSON -> MessagePack and stamping `Vary`/`X-MsgPack-Codec`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Some(Status::Continue);
        };
        Some(engine.apply_response(ctx))
    }

    /// Fallback async response handler delegating directly to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
