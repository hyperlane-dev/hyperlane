use super::*;

/// Implements [`Display`] for [`CborViolationKind`].
impl Display for CborViolationKind {
    /// Formats the CBOR violation category as a concise diagnostic message.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(violation_label(*self))
    }
}

/// Implements [`Display`] for [`CborCodecError`].
impl Display for CborCodecError {
    /// Formats the CBOR codec error into a human-readable diagnostic string.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMaxDepth(depth) => write!(formatter, "{ERR_MSG_INVALID_MAX_DEPTH}{depth}"),
            Self::InvalidMaxItems => formatter.write_str(ERR_MSG_INVALID_MAX_ITEMS),
            Self::InvalidMaxBodyBytes => formatter.write_str(ERR_MSG_INVALID_MAX_BODY_BYTES),
            Self::InvalidPathRule(rule) => write!(formatter, "{ERR_MSG_INVALID_PATH_RULE}{rule}"),
            Self::AlreadyInitialized => formatter.write_str(ERR_MSG_ALREADY_INITIALIZED),
            Self::CodecViolation(kind) => write!(formatter, "{ERR_MSG_CODEC_VIOLATION}{kind}"),
        }
    }
}

/// Implements [`Error`] for [`CborCodecError`].
impl Error for CborCodecError {}

/// Convenience constructors for [`CborCodecRouteRule`].
impl CborCodecRouteRule {
    /// Creates an exact-path override rule applying `mode`.
    ///
    /// # Arguments
    ///
    /// - `P` - Normalized route path string (e.g. `"/healthz"`).
    /// - `CborCodecMode` - Mode override applied to matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed exact-path rule.
    #[must_use]
    pub fn exact<P>(path: P, mode: CborCodecMode) -> Self
    where
        P: Into<String>,
    {
        Self {
            path: path.into(),
            is_prefix: false,
            mode,
            require_deterministic: None,
            max_body_bytes: None,
        }
    }

    /// Creates a segment-bounded prefix override rule applying `mode`.
    ///
    /// # Arguments
    ///
    /// - `P` - Normalized route prefix string (e.g. `"/api/iot"`).
    /// - `CborCodecMode` - Mode override applied to matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed prefix rule.
    #[must_use]
    pub fn prefix<P>(path: P, mode: CborCodecMode) -> Self
    where
        P: Into<String>,
    {
        Self {
            path: path.into(),
            is_prefix: true,
            mode,
            require_deterministic: None,
            max_body_bytes: None,
        }
    }

    /// Creates an exact-path exemption rule bypassing CBOR validation and transcoding.
    ///
    /// # Arguments
    ///
    /// - `P` - Route path to exempt.
    ///
    /// # Returns
    ///
    /// - `Self` - Exempt exact-path rule.
    #[must_use]
    pub fn exempt_exact<P>(path: P) -> Self
    where
        P: Into<String>,
    {
        Self::exact(path, CborCodecMode::Exempt)
    }

    /// Creates a segment-bounded prefix exemption rule bypassing CBOR validation and transcoding.
    ///
    /// # Arguments
    ///
    /// - `P` - Route prefix to exempt.
    ///
    /// # Returns
    ///
    /// - `Self` - Exempt prefix rule.
    #[must_use]
    pub fn exempt_prefix<P>(path: P) -> Self
    where
        P: Into<String>,
    {
        Self::prefix(path, CborCodecMode::Exempt)
    }
}

/// Implements [`Default`] for [`CborCodecConfig`].
impl Default for CborCodecConfig {
    /// Builds the default `BridgeJson` configuration with RFC 8949 safety caps enabled.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            enabled: true,
            mode: CborCodecMode::BridgeJson,
            require_deterministic: false,
            reject_duplicate_keys: true,
            max_depth: DEFAULT_MAX_DEPTH,
            max_items: DEFAULT_MAX_ITEMS,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            tag_policy: CborTagPolicy::AllowAll,
            tag_list: Vec::new(),
            accept_structured_suffix: true,
            decode_request_to_json: true,
            encode_response_to_cbor: true,
            strict_accept: false,
            emit_vary_accept: true,
            emit_diagnostic_header: true,
            monitor_only: false,
            route_rules: Vec::new(),
        }
    }
}

/// Preset factory methods for [`CborCodecConfig`].
impl CborCodecConfig {
    /// Builds a declarative [`CborCodecConfig`] from one of the five enterprise presets.
    ///
    /// # Arguments
    ///
    /// - `CborCodecPreset` - Enterprise preset selector.
    ///
    /// # Returns
    ///
    /// - `Self` - Pre-configured [`CborCodecConfig`].
    #[must_use]
    pub fn from_preset(preset: CborCodecPreset) -> Self {
        match preset {
            CborCodecPreset::StrictIot => Self::strict_iot(),
            CborCodecPreset::ApiBridge => Self::api_bridge(),
            CborCodecPreset::CanonicalDeterministic => Self::canonical_deterministic(),
            CborCodecPreset::PassthroughValidate => Self::passthrough_validate(),
            CborCodecPreset::MonitorAudit => Self::monitor_audit(),
        }
    }

    /// Strict IoT/CoAP gateway preset requiring deterministic CBOR with tight caps and no tags.
    ///
    /// # Returns
    ///
    /// - `Self` - Strict IoT preset configuration.
    #[must_use]
    pub fn strict_iot() -> Self {
        let mut cfg: Self = Self::default();
        let _: &mut Self = cfg
            .set_mode(CborCodecMode::StrictCborOnly)
            .set_require_deterministic(true)
            .set_reject_duplicate_keys(true)
            .set_max_depth(IOT_MAX_DEPTH)
            .set_max_items(IOT_MAX_ITEMS)
            .set_max_body_bytes(IOT_MAX_BODY_BYTES)
            .set_tag_policy(CborTagPolicy::DenyAll)
            .set_decode_request_to_json(false)
            .set_encode_response_to_cbor(true)
            .set_strict_accept(true)
            .set_route_rules(vec![CborCodecRouteRule::exempt_exact(PRESET_HEALTHZ_PATH)]);
        cfg
    }

    /// Bidirectional CBOR <-> JSON API bridge preset for seamless JSON handler interoperability.
    ///
    /// # Returns
    ///
    /// - `Self` - API bridge preset configuration.
    #[must_use]
    pub fn api_bridge() -> Self {
        let mut cfg: Self = Self::default();
        let _: &mut Self = cfg
            .set_mode(CborCodecMode::BridgeJson)
            .set_require_deterministic(false)
            .set_reject_duplicate_keys(true)
            .set_decode_request_to_json(true)
            .set_encode_response_to_cbor(true)
            .set_emit_vary_accept(true)
            .set_emit_diagnostic_header(true)
            .set_route_rules(vec![CborCodecRouteRule::exempt_exact(PRESET_HEALTHZ_PATH)]);
        cfg
    }

    /// Canonical RFC 8949 §4.2 deterministic encoding preset allowing standard RFC 8949 tags (`0,1,2,3,32`).
    ///
    /// # Returns
    ///
    /// - `Self` - Canonical deterministic preset configuration.
    #[must_use]
    pub fn canonical_deterministic() -> Self {
        let mut cfg: Self = Self::default();
        let _: &mut Self = cfg
            .set_mode(CborCodecMode::BridgeJson)
            .set_require_deterministic(true)
            .set_reject_duplicate_keys(true)
            .set_tag_policy(CborTagPolicy::AllowList)
            .set_tag_list(CANONICAL_ALLOWED_TAGS.to_vec())
            .set_decode_request_to_json(true)
            .set_encode_response_to_cbor(true)
            .set_route_rules(vec![CborCodecRouteRule::exempt_exact(PRESET_HEALTHZ_PATH)]);
        cfg
    }

    /// Passthrough validation preset enforcing CBOR DoS/structural guards without body transcoding.
    ///
    /// # Returns
    ///
    /// - `Self` - Passthrough validation preset configuration.
    #[must_use]
    pub fn passthrough_validate() -> Self {
        let mut cfg: Self = Self::default();
        let _: &mut Self = cfg
            .set_mode(CborCodecMode::PassthroughValidate)
            .set_require_deterministic(false)
            .set_reject_duplicate_keys(true)
            .set_decode_request_to_json(false)
            .set_encode_response_to_cbor(false)
            .set_emit_vary_accept(false)
            .set_route_rules(vec![CborCodecRouteRule::exempt_exact(PRESET_HEALTHZ_PATH)]);
        cfg
    }

    /// Non-blocking rollout audit preset logging telemetry without rejecting or mutating traffic.
    ///
    /// # Returns
    ///
    /// - `Self` - Monitor-audit preset configuration.
    #[must_use]
    pub fn monitor_audit() -> Self {
        let mut cfg: Self = Self::default();
        let _: &mut Self = cfg
            .set_mode(CborCodecMode::BridgeJson)
            .set_require_deterministic(true)
            .set_reject_duplicate_keys(true)
            .set_monitor_only(true)
            .set_strict_accept(true)
            .set_route_rules(vec![CborCodecRouteRule::exempt_exact(PRESET_HEALTHZ_PATH)]);
        cfg
    }
}

/// Compilation and lookup methods on [`CompiledRouteTable`].
impl CompiledRouteTable {
    /// Compiles and validates declarative route rules into exact and longest-prefix tables.
    ///
    /// # Arguments
    ///
    /// - `Vec<CborCodecRouteRule>` - Raw declarative route override rules.
    ///
    /// # Returns
    ///
    /// - `Result<Self, CborCodecError>` - Compiled route table or path/limit validation error.
    pub(crate) fn compile(rules: Vec<CborCodecRouteRule>) -> Result<Self, CborCodecError> {
        let mut exact: Vec<CompiledRouteRule> = Vec::new();
        let mut prefixes: Vec<CompiledRouteRule> = Vec::new();
        let mut prefix_first_byte_mask: [u64; 4] = [0u64; 4];
        let mut has_root_prefix: bool = false;
        for rule in rules {
            if rule.try_get_max_body_bytes() == Some(0) {
                return Err(CborCodecError::InvalidMaxBodyBytes);
            }
            let normalized: String = normalize_route_path(rule.get_path().as_str())?;
            let compiled: CompiledRouteRule = CompiledRouteRule {
                path: normalized,
                mode: rule.get_mode(),
                require_deterministic: rule.try_get_require_deterministic(),
                max_body_bytes: rule.try_get_max_body_bytes(),
            };
            if rule.get_is_prefix() {
                if compiled.path == ROOT_PATH {
                    has_root_prefix = true;
                } else {
                    set_u256_mask_bit(&mut prefix_first_byte_mask, compiled.path.as_bytes()[1]);
                }
                prefixes.push(compiled);
            } else {
                exact.push(compiled);
            }
        }
        prefixes.sort_by(cmp_prefix_rules_desc);
        Ok(Self {
            exact: exact.into_boxed_slice(),
            prefixes: prefixes.into_boxed_slice(),
            prefix_first_byte_mask,
            has_root_prefix,
        })
    }

    /// Resolves the most specific route rule matching `path` (exact match first, then longest prefix).
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledRouteRule>` - Matching route rule, if any.
    #[inline(always)]
    pub(crate) fn match_path(&self, path: &str) -> Option<&CompiledRouteRule> {
        let Self {
            exact,
            prefixes,
            prefix_first_byte_mask,
            has_root_prefix,
        } = self;
        for rule in exact.iter() {
            if rule.path.as_str() == path {
                return Some(rule);
            }
        }
        if prefixes.is_empty() {
            return None;
        }
        let path_bytes: &[u8] = path.as_bytes();
        let may_match_non_root: bool = path_bytes.len() >= 2
            && path_bytes[0] == b'/'
            && test_u256_mask_bit(prefix_first_byte_mask, path_bytes[1]);
        if !may_match_non_root && !*has_root_prefix {
            return None;
        }
        prefixes
            .iter()
            .find(|rule: &&CompiledRouteRule| matches_segment_prefix(path, rule.path.as_str()))
    }
}

/// Internal evaluation and wire emission methods on [`CborCodecEngineInner`].
impl CborCodecEngineInner {
    /// Returns the calling thread's telemetry stripe reference.
    ///
    /// # Returns
    ///
    /// - `&CborCodecTelemetryStripe` - Cache-line-isolated telemetry stripe.
    #[inline(always)]
    pub(crate) fn stripe(&self) -> &CborCodecTelemetryStripe {
        let Self { telemetry, .. } = self;
        &telemetry[current_telemetry_stripe()]
    }

    /// Resolves the effective `(mode, require_deterministic, max_body_bytes)` policy for `path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `ResolvedRoutePolicy` - Effective mode, deterministic flag, and body byte cap.
    #[inline(always)]
    pub(crate) fn resolve_policy(&self, path: &str) -> ResolvedRoutePolicy {
        let Self {
            mode,
            require_deterministic,
            max_body_bytes,
            route_table,
            ..
        } = self;
        if let Some(rule) = route_table.match_path(path) {
            return (
                rule.mode,
                rule.require_deterministic.unwrap_or(*require_deterministic),
                rule.max_body_bytes.unwrap_or(*max_body_bytes),
            );
        }
        (*mode, *require_deterministic, *max_body_bytes)
    }

    /// Builds [`CborValidateOpts`] using the resolved route deterministic flag and byte cap.
    ///
    /// # Arguments
    ///
    /// - `bool` - Effective `require_deterministic` flag.
    /// - `usize` - Effective `max_body_bytes` cap.
    ///
    /// # Returns
    ///
    /// - `CborValidateOpts<'_>` - Validation option bundle.
    #[inline(always)]
    pub(crate) fn validation_opts(
        &self,
        require_deterministic: bool,
        max_body_bytes: usize,
    ) -> CborValidateOpts<'_> {
        let Self {
            reject_duplicate_keys,
            max_depth,
            max_items,
            tag_policy,
            tag_list,
            ..
        } = self;
        CborValidateOpts {
            require_deterministic,
            reject_duplicate_keys: *reject_duplicate_keys,
            max_depth: *max_depth,
            max_items: *max_items,
            max_body_bytes,
            tag_policy: *tag_policy,
            tag_list,
        }
    }

    /// Evaluates one incoming HTTP request synchronously, mutating the request body to JSON when
    /// transcoding is active and returning any rejection status to emit.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<PendingRejectStatus>` - `Some(status)` when blocked, or `None` when allowed to continue.
    pub(crate) fn evaluate_request_core(&self, ctx: &mut Context) -> Option<PendingRejectStatus> {
        let Self {
            enabled,
            accept_structured_suffix,
            decode_request_to_json,
            strict_accept,
            monitor_only,
            ..
        } = self;
        let stripe: &CborCodecTelemetryStripe = self.stripe();
        stripe
            .total_requests
            .fetch_add(1, atomic::Ordering::Relaxed);
        if !*enabled {
            stripe
                .bypass_disabled
                .fetch_add(1, atomic::Ordering::Relaxed);
            let mut summary: CborCodecSummary = CborCodecSummary::default();
            let _: &mut CborCodecSummary = summary
                .set_decision(CborCodecDecision::BypassDisabled)
                .set_status_label(CODEC_STATUS_BYPASS.to_owned())
                .set_bypassed(true);
            stash_summary_reusing_slot(ctx, summary);
            return None;
        }
        if ctx
            .try_get_attribute_ref::<CborCodecSummary, &str>(CBOR_CODEC_ATTR)
            .is_some_and(|existing: &CborCodecSummary| {
                existing.get_decision() == CborCodecDecision::BypassManual
            })
        {
            stripe.bypass_manual.fetch_add(1, atomic::Ordering::Relaxed);
            return None;
        }
        let path: &str = ctx.get_request().get_path().as_str();
        let (eff_mode, eff_det, eff_max_bytes): ResolvedRoutePolicy = self.resolve_policy(path);
        if eff_mode == CborCodecMode::Exempt {
            stripe
                .bypass_exempt_route
                .fetch_add(1, atomic::Ordering::Relaxed);
            let mut summary: CborCodecSummary = CborCodecSummary::default();
            let _: &mut CborCodecSummary = summary
                .set_decision(CborCodecDecision::BypassExemptRoute)
                .set_status_label(CODEC_STATUS_BYPASS.to_owned())
                .set_applied_mode(CborCodecMode::Exempt)
                .set_bypassed(true);
            stash_summary_reusing_slot(ctx, summary);
            return None;
        }
        let cbor_only: bool = eff_mode == CborCodecMode::StrictCborOnly;
        let negotiated: CborNegotiatedFormat = negotiate_accept_format(
            find_request_header_value(ctx.get_request().get_headers(), HEADER_ACCEPT_LOWER),
            *accept_structured_suffix,
            cbor_only,
        );
        let content_type_opt: Option<&str> =
            find_request_header_value(ctx.get_request().get_headers(), HEADER_CONTENT_TYPE_LOWER);
        let request_is_cbor: bool = content_type_opt
            .is_some_and(|ct: &str| is_cbor_media_type(ct, *accept_structured_suffix));
        let has_body: bool = !ctx.get_request().get_body().is_empty();
        let expects_body: bool = method_expects_body(ctx.get_request().get_method());
        let mut summary: CborCodecSummary = CborCodecSummary::default();
        let _: &mut CborCodecSummary = summary
            .set_applied_mode(eff_mode)
            .set_negotiated_format(negotiated)
            .set_request_was_cbor(request_is_cbor)
            .set_monitor_only(*monitor_only)
            .set_require_deterministic(eff_det)
            .set_effective_max_body_bytes(eff_max_bytes);
        if (cbor_only || *strict_accept) && negotiated == CborNegotiatedFormat::Unacceptable {
            if *monitor_only {
                stripe
                    .monitor_only_violations
                    .fetch_add(1, atomic::Ordering::Relaxed);
                let _: &mut CborCodecSummary = summary
                    .set_decision(CborCodecDecision::MonitorViolation)
                    .set_status_label(CODEC_STATUS_REJECTED.to_owned());
                stash_summary_reusing_slot(ctx, summary);
                return None;
            }
            stripe
                .rejected_not_acceptable
                .fetch_add(1, atomic::Ordering::Relaxed);
            let _: &mut CborCodecSummary = summary
                .set_decision(CborCodecDecision::RejectedNotAcceptable)
                .set_status_label(CODEC_STATUS_REJECTED.to_owned())
                .set_blocked(true);
            stash_summary_reusing_slot(ctx, summary);
            return Some(PendingRejectStatus::NotAcceptable);
        }
        if cbor_only && (has_body || expects_body) && !request_is_cbor {
            if *monitor_only {
                stripe
                    .monitor_only_violations
                    .fetch_add(1, atomic::Ordering::Relaxed);
                let _: &mut CborCodecSummary = summary
                    .set_decision(CborCodecDecision::MonitorViolation)
                    .set_status_label(CODEC_STATUS_REJECTED.to_owned());
                stash_summary_reusing_slot(ctx, summary);
                return None;
            }
            stripe
                .rejected_unsupported_media_type
                .fetch_add(1, atomic::Ordering::Relaxed);
            let _: &mut CborCodecSummary = summary
                .set_decision(CborCodecDecision::RejectedUnsupportedMediaType)
                .set_status_label(CODEC_STATUS_REJECTED.to_owned())
                .set_blocked(true);
            stash_summary_reusing_slot(ctx, summary);
            return Some(PendingRejectStatus::UnsupportedMediaType);
        }
        if !request_is_cbor || !has_body {
            stripe
                .passthrough_requests
                .fetch_add(1, atomic::Ordering::Relaxed);
            let _: &mut CborCodecSummary = summary
                .set_decision(CborCodecDecision::Passthrough)
                .set_status_label(CODEC_STATUS_PASSTHROUGH.to_owned());
            stash_summary_reusing_slot(ctx, summary);
            return None;
        }
        let opts: CborValidateOpts<'_> = self.validation_opts(eff_det, eff_max_bytes);
        let report: CborValidationReport =
            match validate_cbor_bytes(ctx.get_request().get_body(), opts) {
                Ok(report) => report,
                Err(kind) => {
                    let _: &mut CborCodecSummary = summary.set_violation(Some(kind));
                    if *monitor_only {
                        stripe
                            .monitor_only_violations
                            .fetch_add(1, atomic::Ordering::Relaxed);
                        let _: &mut CborCodecSummary = summary
                            .set_decision(CborCodecDecision::MonitorViolation)
                            .set_status_label(CODEC_STATUS_REJECTED.to_owned());
                        stash_summary_reusing_slot(ctx, summary);
                        return None;
                    }
                    if kind == CborViolationKind::MaxBodyBytesExceeded {
                        stripe
                            .rejected_too_large
                            .fetch_add(1, atomic::Ordering::Relaxed);
                        let _: &mut CborCodecSummary = summary
                            .set_decision(CborCodecDecision::RejectedTooLarge)
                            .set_status_label(CODEC_STATUS_REJECTED.to_owned())
                            .set_blocked(true);
                        stash_summary_reusing_slot(ctx, summary);
                        return Some(PendingRejectStatus::PayloadTooLarge);
                    }
                    stripe
                        .rejected_bad_cbor
                        .fetch_add(1, atomic::Ordering::Relaxed);
                    let _: &mut CborCodecSummary = summary
                        .set_decision(CborCodecDecision::RejectedBadCbor)
                        .set_status_label(CODEC_STATUS_REJECTED.to_owned())
                        .set_blocked(true);
                    stash_summary_reusing_slot(ctx, summary);
                    return Some(PendingRejectStatus::BadRequest);
                }
            };
        let _: &mut CborCodecSummary = summary
            .set_validated_items(report.get_item_count())
            .set_validated_depth(report.get_max_depth_seen());
        let should_decode: bool =
            eff_mode == CborCodecMode::BridgeJson && *decode_request_to_json && !*monitor_only;
        if should_decode {
            match cbor_to_json_bytes(ctx.get_request().get_body(), eff_max_bytes) {
                Ok(json_body) => {
                    let json_len: String = json_body.len().to_string();
                    let req: &mut Request = ctx.get_mut_request();
                    let _: &mut Request = req.set_body(json_body);
                    replace_request_header(req, HEADER_CONTENT_TYPE_LOWER, MEDIA_TYPE_JSON);
                    replace_request_header(req, HEADER_CONTENT_LENGTH_LOWER, json_len.as_str());
                    stripe
                        .validated_cbor_requests
                        .fetch_add(1, atomic::Ordering::Relaxed);
                    stripe
                        .decoded_cbor_to_json
                        .fetch_add(1, atomic::Ordering::Relaxed);
                    let _: &mut CborCodecSummary = summary
                        .set_decision(CborCodecDecision::DecodedCborToJson)
                        .set_status_label(CODEC_STATUS_DECODED_TO_JSON.to_owned())
                        .set_request_decoded_to_json(true);
                    stash_summary_reusing_slot(ctx, summary);
                    return None;
                }
                Err(kind) => {
                    let _: &mut CborCodecSummary = summary.set_violation(Some(kind));
                    if kind == CborViolationKind::MaxBodyBytesExceeded {
                        stripe
                            .rejected_too_large
                            .fetch_add(1, atomic::Ordering::Relaxed);
                        let _: &mut CborCodecSummary = summary
                            .set_decision(CborCodecDecision::RejectedTooLarge)
                            .set_status_label(CODEC_STATUS_REJECTED.to_owned())
                            .set_blocked(true);
                        stash_summary_reusing_slot(ctx, summary);
                        return Some(PendingRejectStatus::PayloadTooLarge);
                    }
                    stripe
                        .rejected_bad_cbor
                        .fetch_add(1, atomic::Ordering::Relaxed);
                    let _: &mut CborCodecSummary = summary
                        .set_decision(CborCodecDecision::RejectedBadCbor)
                        .set_status_label(CODEC_STATUS_REJECTED.to_owned())
                        .set_blocked(true);
                    stash_summary_reusing_slot(ctx, summary);
                    return Some(PendingRejectStatus::BadRequest);
                }
            }
        }
        stripe
            .validated_cbor_requests
            .fetch_add(1, atomic::Ordering::Relaxed);
        let _: &mut CborCodecSummary = summary
            .set_decision(CborCodecDecision::ValidatedCbor)
            .set_status_label(CODEC_STATUS_VALIDATED.to_owned());
        stash_summary_reusing_slot(ctx, summary);
        None
    }

    /// Emits a frozen HTTP/1.1 rejection wire frame (or HTTP/2 / HTTP/3 structured response) over `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    /// - `PendingRejectStatus` - Precomputed rejection status code.
    pub(crate) async fn emit_reject_response(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        status: PendingRejectStatus,
    ) {
        let Self {
            frozen,
            emit_vary_accept,
            emit_diagnostic_header,
            ..
        } = self;
        let is_head: bool = ctx.get_request().get_method().is_head();
        let is_h11: bool = ctx.get_request().get_version().is_http1_1();
        if is_h11 {
            let wire: &[u8] = match (status, is_head) {
                (PendingRejectStatus::BadRequest, false) => &frozen.bad_request_full,
                (PendingRejectStatus::BadRequest, true) => &frozen.bad_request_head,
                (PendingRejectStatus::NotAcceptable, false) => &frozen.not_acceptable_full,
                (PendingRejectStatus::NotAcceptable, true) => &frozen.not_acceptable_head,
                (PendingRejectStatus::PayloadTooLarge, false) => &frozen.too_large_full,
                (PendingRejectStatus::PayloadTooLarge, true) => &frozen.too_large_head,
                (PendingRejectStatus::UnsupportedMediaType, false) => {
                    &frozen.unsupported_media_full
                }
                (PendingRejectStatus::UnsupportedMediaType, true) => &frozen.unsupported_media_head,
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let (code, body): (usize, &str) = match status {
            PendingRejectStatus::BadRequest => (STATUS_BAD_REQUEST, BODY_BAD_REQUEST),
            PendingRejectStatus::NotAcceptable => (STATUS_NOT_ACCEPTABLE, BODY_NOT_ACCEPTABLE),
            PendingRejectStatus::PayloadTooLarge => {
                (STATUS_PAYLOAD_TOO_LARGE, BODY_PAYLOAD_TOO_LARGE)
            }
            PendingRejectStatus::UnsupportedMediaType => {
                (STATUS_UNSUPPORTED_MEDIA_TYPE, BODY_UNSUPPORTED_MEDIA_TYPE)
            }
        };
        {
            let response: &mut Response = ctx.get_mut_response();
            let _: &mut Response = response
                .set_status_code(code)
                .set_header(CONTENT_TYPE, REJECT_CONTENT_TYPE)
                .set_header(CONTENT_LENGTH, body.len().to_string());
            if *emit_vary_accept {
                let _: &mut Response = response.set_header(VARY, VARY_TOKEN_ACCEPT);
            }
            if *emit_diagnostic_header {
                let _: &mut Response =
                    response.set_header(HEADER_CBOR_CODEC, CODEC_STATUS_REJECTED);
            }
            if !is_head {
                let _: &mut Response = response.set_body(body.as_bytes());
            }
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Processes outgoing responses: optionally transcodes JSON bodies to CBOR, stamps `Vary: Accept`,
    /// and emits `X-Cbor-Codec`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `CborCodecSummary` - Updated per-request summary.
    pub(crate) fn evaluate_response_core(&self, ctx: &mut Context) -> CborCodecSummary {
        let Self {
            enabled,
            max_depth,
            max_items,
            encode_response_to_cbor,
            emit_vary_accept,
            emit_diagnostic_header,
            monitor_only,
            ..
        } = self;
        let stripe: &CborCodecTelemetryStripe = self.stripe();
        stripe
            .total_responses
            .fetch_add(1, atomic::Ordering::Relaxed);
        let mut summary: CborCodecSummary = ctx
            .try_get_attribute_ref::<CborCodecSummary, &str>(CBOR_CODEC_ATTR)
            .cloned()
            .unwrap_or_default();
        if !*enabled || summary.get_bypassed() || summary.get_blocked() {
            if *emit_diagnostic_header && !summary.get_status_label().is_empty() {
                replace_response_header(
                    ctx.get_mut_response(),
                    HEADER_CBOR_CODEC,
                    HEADER_CBOR_CODEC_LOWER,
                    summary.get_status_label().as_str(),
                );
            }
            return summary;
        }
        let can_encode: bool = *encode_response_to_cbor
            && !*monitor_only
            && summary.get_applied_mode() != CborCodecMode::PassthroughValidate
            && summary.get_negotiated_format() == CborNegotiatedFormat::Cbor;
        if *emit_vary_accept && summary.get_applied_mode() != CborCodecMode::PassthroughValidate {
            merge_vary_accept(ctx.get_mut_response());
        }
        if can_encode {
            let is_encoded_already: bool = find_response_header_value(
                ctx.get_response().get_headers(),
                HEADER_CONTENT_ENCODING_LOWER,
            )
            .is_some_and(|enc: &str| !enc.trim().eq_ignore_ascii_case(ENCODING_IDENTITY));
            let resp_is_json: bool = find_response_header_value(
                ctx.get_response().get_headers(),
                HEADER_CONTENT_TYPE_LOWER,
            )
            .is_some_and(is_json_media_type);
            let resp_has_body: bool = !ctx.get_response().get_body().is_empty();
            if !is_encoded_already && resp_is_json && resp_has_body {
                let max_bytes: usize = summary.get_effective_max_body_bytes();
                let sort_keys: bool = summary.get_require_deterministic();
                match json_to_cbor_bytes(
                    ctx.get_response().get_body(),
                    *max_depth,
                    *max_items,
                    max_bytes,
                    sort_keys,
                ) {
                    Ok(cbor_bytes) => {
                        let cbor_len: String = cbor_bytes.len().to_string();
                        let resp: &mut Response = ctx.get_mut_response();
                        let _: &mut Response = resp.set_body(cbor_bytes);
                        replace_response_header(
                            resp,
                            CONTENT_TYPE,
                            HEADER_CONTENT_TYPE_LOWER,
                            MEDIA_TYPE_CBOR,
                        );
                        replace_response_header(
                            resp,
                            CONTENT_LENGTH,
                            HEADER_CONTENT_LENGTH_LOWER,
                            cbor_len.as_str(),
                        );
                        stripe
                            .encoded_json_to_cbor
                            .fetch_add(1, atomic::Ordering::Relaxed);
                        let _: &mut CborCodecSummary = summary
                            .set_decision(CborCodecDecision::EncodedJsonToCbor)
                            .set_status_label(CODEC_STATUS_ENCODED_TO_CBOR.to_owned())
                            .set_response_encoded_to_cbor(true);
                    }
                    Err(kind) => {
                        stripe
                            .response_encode_skipped
                            .fetch_add(1, atomic::Ordering::Relaxed);
                        let _: &mut CborCodecSummary = summary.set_violation(Some(kind));
                    }
                }
            }
        }
        if *emit_diagnostic_header && !summary.get_status_label().is_empty() {
            replace_response_header(
                ctx.get_mut_response(),
                HEADER_CBOR_CODEC,
                HEADER_CBOR_CODEC_LOWER,
                summary.get_status_label().as_str(),
            );
        }
        stash_summary_reusing_slot(ctx, summary.clone());
        summary
    }
}

/// Public compilation, standalone CBOR/JSON codec, middleware execution, and telemetry API on [`CborCodecEngine`].
impl CborCodecEngine {
    /// Compiles and validates a [`CborCodecConfig`] into an immutable [`CborCodecEngine`].
    ///
    /// # Arguments
    ///
    /// - `CborCodecConfig` - Declarative CBOR codec configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, CborCodecError>` - Compiled engine or validation error.
    pub fn new(config: CborCodecConfig) -> Result<Self, CborCodecError> {
        let max_depth: usize = config.get_max_depth();
        if max_depth == 0 || max_depth > HARD_MAX_DEPTH {
            return Err(CborCodecError::InvalidMaxDepth(max_depth));
        }
        let max_items: usize = config.get_max_items();
        if max_items == 0 {
            return Err(CborCodecError::InvalidMaxItems);
        }
        let max_body_bytes: usize = config.get_max_body_bytes();
        if max_body_bytes == 0 {
            return Err(CborCodecError::InvalidMaxBodyBytes);
        }
        let route_table: CompiledRouteTable =
            CompiledRouteTable::compile(config.get_route_rules().clone())?;
        let mut tag_list: Vec<u64> = config.get_tag_list().clone();
        tag_list.sort_unstable();
        tag_list.dedup();
        let emit_vary_accept: bool = config.get_emit_vary_accept();
        let emit_diagnostic_header: bool = config.get_emit_diagnostic_header();
        let (bad_request_full, bad_request_head): (Box<[u8]>, Box<[u8]>) = build_frozen_frame_pair(
            STATUS_BAD_REQUEST,
            REASON_BAD_REQUEST,
            BODY_BAD_REQUEST,
            emit_vary_accept,
            emit_diagnostic_header,
        );
        let (not_acceptable_full, not_acceptable_head): (Box<[u8]>, Box<[u8]>) =
            build_frozen_frame_pair(
                STATUS_NOT_ACCEPTABLE,
                REASON_NOT_ACCEPTABLE,
                BODY_NOT_ACCEPTABLE,
                emit_vary_accept,
                emit_diagnostic_header,
            );
        let (too_large_full, too_large_head): (Box<[u8]>, Box<[u8]>) = build_frozen_frame_pair(
            STATUS_PAYLOAD_TOO_LARGE,
            REASON_PAYLOAD_TOO_LARGE,
            BODY_PAYLOAD_TOO_LARGE,
            emit_vary_accept,
            emit_diagnostic_header,
        );
        let (unsupported_media_full, unsupported_media_head): (Box<[u8]>, Box<[u8]>) =
            build_frozen_frame_pair(
                STATUS_UNSUPPORTED_MEDIA_TYPE,
                REASON_UNSUPPORTED_MEDIA_TYPE,
                BODY_UNSUPPORTED_MEDIA_TYPE,
                emit_vary_accept,
                emit_diagnostic_header,
            );
        let frozen: FrozenRejectFrames = FrozenRejectFrames {
            bad_request_full,
            bad_request_head,
            not_acceptable_full,
            not_acceptable_head,
            too_large_full,
            too_large_head,
            unsupported_media_full,
            unsupported_media_head,
        };
        let telemetry: TelemetryStripeArray =
            from_fn(|_: usize| CborCodecTelemetryStripe::default());
        let inner: CborCodecEngineInner = CborCodecEngineInner {
            enabled: config.get_enabled(),
            mode: config.get_mode(),
            require_deterministic: config.get_require_deterministic(),
            reject_duplicate_keys: config.get_reject_duplicate_keys(),
            max_depth,
            max_items,
            max_body_bytes,
            tag_policy: config.get_tag_policy(),
            tag_list: tag_list.into_boxed_slice(),
            accept_structured_suffix: config.get_accept_structured_suffix(),
            decode_request_to_json: config.get_decode_request_to_json(),
            encode_response_to_cbor: config.get_encode_response_to_cbor(),
            strict_accept: config.get_strict_accept(),
            emit_vary_accept,
            emit_diagnostic_header,
            monitor_only: config.get_monitor_only(),
            route_table,
            frozen,
            telemetry,
        };
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    /// Compiles one of the five enterprise presets directly into a [`CborCodecEngine`].
    ///
    /// # Arguments
    ///
    /// - `CborCodecPreset` - Enterprise preset identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled immutable engine.
    #[must_use]
    pub fn from_preset(preset: CborCodecPreset) -> Self {
        let config: CborCodecConfig = CborCodecConfig::from_preset(preset);
        let mut tag_list: Vec<u64> = config.get_tag_list().clone();
        tag_list.sort_unstable();
        tag_list.dedup();
        let route_rules: Vec<CompiledRouteRule> = config
            .get_route_rules()
            .iter()
            .map(|rule: &CborCodecRouteRule| CompiledRouteRule {
                path: rule.get_path().clone(),
                mode: rule.get_mode(),
                require_deterministic: rule.try_get_require_deterministic(),
                max_body_bytes: rule.try_get_max_body_bytes(),
            })
            .collect();
        let route_table: CompiledRouteTable = CompiledRouteTable {
            exact: route_rules.into_boxed_slice(),
            prefixes: Box::from([]),
            prefix_first_byte_mask: [0u64; 4],
            has_root_prefix: false,
        };
        let emit_vary_accept: bool = config.get_emit_vary_accept();
        let emit_diagnostic_header: bool = config.get_emit_diagnostic_header();
        let (bad_request_full, bad_request_head): (Box<[u8]>, Box<[u8]>) = build_frozen_frame_pair(
            STATUS_BAD_REQUEST,
            REASON_BAD_REQUEST,
            BODY_BAD_REQUEST,
            emit_vary_accept,
            emit_diagnostic_header,
        );
        let (not_acceptable_full, not_acceptable_head): (Box<[u8]>, Box<[u8]>) =
            build_frozen_frame_pair(
                STATUS_NOT_ACCEPTABLE,
                REASON_NOT_ACCEPTABLE,
                BODY_NOT_ACCEPTABLE,
                emit_vary_accept,
                emit_diagnostic_header,
            );
        let (too_large_full, too_large_head): (Box<[u8]>, Box<[u8]>) = build_frozen_frame_pair(
            STATUS_PAYLOAD_TOO_LARGE,
            REASON_PAYLOAD_TOO_LARGE,
            BODY_PAYLOAD_TOO_LARGE,
            emit_vary_accept,
            emit_diagnostic_header,
        );
        let (unsupported_media_full, unsupported_media_head): (Box<[u8]>, Box<[u8]>) =
            build_frozen_frame_pair(
                STATUS_UNSUPPORTED_MEDIA_TYPE,
                REASON_UNSUPPORTED_MEDIA_TYPE,
                BODY_UNSUPPORTED_MEDIA_TYPE,
                emit_vary_accept,
                emit_diagnostic_header,
            );
        let inner: CborCodecEngineInner = CborCodecEngineInner {
            enabled: config.get_enabled(),
            mode: config.get_mode(),
            require_deterministic: config.get_require_deterministic(),
            reject_duplicate_keys: config.get_reject_duplicate_keys(),
            max_depth: config.get_max_depth(),
            max_items: config.get_max_items(),
            max_body_bytes: config.get_max_body_bytes(),
            tag_policy: config.get_tag_policy(),
            tag_list: tag_list.into_boxed_slice(),
            accept_structured_suffix: config.get_accept_structured_suffix(),
            decode_request_to_json: config.get_decode_request_to_json(),
            encode_response_to_cbor: config.get_encode_response_to_cbor(),
            strict_accept: config.get_strict_accept(),
            emit_vary_accept,
            emit_diagnostic_header,
            monitor_only: config.get_monitor_only(),
            route_table,
            frozen: FrozenRejectFrames {
                bad_request_full,
                bad_request_head,
                not_acceptable_full,
                not_acceptable_head,
                too_large_full,
                too_large_head,
                unsupported_media_full,
                unsupported_media_head,
            },
            telemetry: from_fn(|_: usize| CborCodecTelemetryStripe::default()),
        };
        Self {
            inner: Arc::new(inner),
        }
    }

    /// Validates an RFC 8949 CBOR byte slice against this engine's configured limits and policies.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Candidate CBOR payload bytes.
    ///
    /// # Returns
    ///
    /// - `Result<CborValidationReport, CborCodecError>` - Structural validation report or codec error.
    pub fn validate_cbor(&self, input: &[u8]) -> Result<CborValidationReport, CborCodecError> {
        let Self { inner } = self;
        let opts: CborValidateOpts<'_> =
            inner.validation_opts(inner.require_deterministic, inner.max_body_bytes);
        validate_cbor_bytes(input, opts).map_err(CborCodecError::CodecViolation)
    }

    /// Validates and transcodes a CBOR byte slice into UTF-8 JSON bytes using this engine's limits.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Candidate CBOR payload bytes.
    ///
    /// # Returns
    ///
    /// - `Result<Vec<u8>, CborCodecError>` - Transcoded JSON bytes or codec error.
    pub fn cbor_to_json(&self, input: &[u8]) -> Result<Vec<u8>, CborCodecError> {
        let Self { inner } = self;
        let _: CborValidationReport = self.validate_cbor(input)?;
        cbor_to_json_bytes(input, inner.max_body_bytes).map_err(CborCodecError::CodecViolation)
    }

    /// Transcodes a UTF-8 JSON byte slice into definite-length RFC 8949 CBOR bytes.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Candidate UTF-8 JSON payload bytes.
    ///
    /// # Returns
    ///
    /// - `Result<Vec<u8>, CborCodecError>` - Encoded CBOR bytes or codec error.
    pub fn json_to_cbor(&self, input: &[u8]) -> Result<Vec<u8>, CborCodecError> {
        let Self { inner } = self;
        json_to_cbor_bytes(
            input,
            inner.max_depth,
            inner.max_items,
            inner.max_body_bytes,
            inner.require_deterministic,
        )
        .map_err(CborCodecError::CodecViolation)
    }

    /// Negotiates the preferred representation from an HTTP `Accept` header using this engine's settings.
    ///
    /// # Arguments
    ///
    /// - `Option<&str>` - Optional raw `Accept` header value.
    ///
    /// # Returns
    ///
    /// - `CborNegotiatedFormat` - Negotiated format decision.
    #[must_use]
    pub fn negotiate_accept(&self, accept_header: Option<&str>) -> CborNegotiatedFormat {
        let Self { inner } = self;
        negotiate_accept_format(
            accept_header,
            inner.accept_structured_suffix,
            inner.mode == CborCodecMode::StrictCborOnly,
        )
    }

    /// Evaluates an incoming request synchronously for allowed traffic, deferring wire rejection to async.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed, or `None` when async rejection emission is needed.
    #[inline(always)]
    pub fn process_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Self { inner } = self;
        if let Some(reject) = inner.evaluate_request_core(ctx) {
            let _: &mut Context = ctx.set_attribute(PENDING_REJECT_ATTR, reject);
            return None;
        }
        Some(Status::Continue)
    }

    /// Evaluates an incoming request and emits any frozen rejection response asynchronously over `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] when blocked, or [`Status::Continue`].
    pub async fn process_request_async(&self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Self { inner } = self;
        let pending: Option<PendingRejectStatus> = ctx
            .try_get_attribute_ref::<PendingRejectStatus, &str>(PENDING_REJECT_ATTR)
            .copied();
        if let Some(status) = pending {
            let _: &mut Context = ctx.remove_attribute(PENDING_REJECT_ATTR);
            inner.emit_reject_response(stream, ctx, status).await;
            return Status::Reject;
        }
        if let Some(status) = inner.evaluate_request_core(ctx) {
            inner.emit_reject_response(stream, ctx, status).await;
            return Status::Reject;
        }
        Status::Continue
    }

    /// Processes an outgoing response synchronously (JSON -> CBOR transcoding, `Vary: Accept`, `X-Cbor-Codec`).
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `CborCodecSummary` - Updated per-request summary.
    #[inline(always)]
    pub fn evaluate_response(&self, ctx: &mut Context) -> CborCodecSummary {
        let Self { inner } = self;
        inner.evaluate_response_core(ctx)
    }

    /// Aggregates all 32 lock-free telemetry stripes into a point-in-time [`CborCodecStats`] snapshot.
    ///
    /// # Returns
    ///
    /// - `CborCodecStats` - Aggregated telemetry counters.
    #[must_use]
    pub fn stats(&self) -> CborCodecStats {
        let Self { inner } = self;
        let mut stats: CborCodecStats = CborCodecStats::default();
        for stripe in inner.telemetry.iter() {
            stats.total_requests += stripe.total_requests.load(atomic::Ordering::Relaxed);
            stats.total_responses += stripe.total_responses.load(atomic::Ordering::Relaxed);
            stats.validated_cbor_requests += stripe
                .validated_cbor_requests
                .load(atomic::Ordering::Relaxed);
            stats.decoded_cbor_to_json +=
                stripe.decoded_cbor_to_json.load(atomic::Ordering::Relaxed);
            stats.encoded_json_to_cbor +=
                stripe.encoded_json_to_cbor.load(atomic::Ordering::Relaxed);
            stats.passthrough_requests +=
                stripe.passthrough_requests.load(atomic::Ordering::Relaxed);
            stats.bypass_disabled += stripe.bypass_disabled.load(atomic::Ordering::Relaxed);
            stats.bypass_exempt_route += stripe.bypass_exempt_route.load(atomic::Ordering::Relaxed);
            stats.bypass_manual += stripe.bypass_manual.load(atomic::Ordering::Relaxed);
            stats.rejected_bad_cbor += stripe.rejected_bad_cbor.load(atomic::Ordering::Relaxed);
            stats.rejected_too_large += stripe.rejected_too_large.load(atomic::Ordering::Relaxed);
            stats.rejected_unsupported_media_type += stripe
                .rejected_unsupported_media_type
                .load(atomic::Ordering::Relaxed);
            stats.rejected_not_acceptable += stripe
                .rejected_not_acceptable
                .load(atomic::Ordering::Relaxed);
            stats.monitor_only_violations += stripe
                .monitor_only_violations
                .load(atomic::Ordering::Relaxed);
            stats.response_encode_skipped += stripe
                .response_encode_skipped
                .load(atomic::Ordering::Relaxed);
        }
        stats
    }

    /// Zeroes all 32 lock-free telemetry stripes.
    pub fn reset_stats(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.total_requests.store(0, atomic::Ordering::Relaxed);
            stripe.total_responses.store(0, atomic::Ordering::Relaxed);
            stripe
                .validated_cbor_requests
                .store(0, atomic::Ordering::Relaxed);
            stripe
                .decoded_cbor_to_json
                .store(0, atomic::Ordering::Relaxed);
            stripe
                .encoded_json_to_cbor
                .store(0, atomic::Ordering::Relaxed);
            stripe
                .passthrough_requests
                .store(0, atomic::Ordering::Relaxed);
            stripe.bypass_disabled.store(0, atomic::Ordering::Relaxed);
            stripe
                .bypass_exempt_route
                .store(0, atomic::Ordering::Relaxed);
            stripe.bypass_manual.store(0, atomic::Ordering::Relaxed);
            stripe.rejected_bad_cbor.store(0, atomic::Ordering::Relaxed);
            stripe
                .rejected_too_large
                .store(0, atomic::Ordering::Relaxed);
            stripe
                .rejected_unsupported_media_type
                .store(0, atomic::Ordering::Relaxed);
            stripe
                .rejected_not_acceptable
                .store(0, atomic::Ordering::Relaxed);
            stripe
                .monitor_only_violations
                .store(0, atomic::Ordering::Relaxed);
            stripe
                .response_encode_skipped
                .store(0, atomic::Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle and per-request [`Context`] helper namespace [`CborCodecPlugin`].
impl CborCodecPlugin {
    /// Compiles `config` and installs the resulting [`CborCodecEngine`] as the global singleton.
    ///
    /// # Arguments
    ///
    /// - `CborCodecConfig` - Declarative CBOR codec configuration.
    ///
    /// # Returns
    ///
    /// - `Result<CborCodecEngine, CborCodecError>` - Installed engine handle or initialization error.
    pub fn init(config: CborCodecConfig) -> Result<CborCodecEngine, CborCodecError> {
        let engine: CborCodecEngine = CborCodecEngine::new(config)?;
        Self::init_engine(engine)
    }

    /// Installs an already-compiled [`CborCodecEngine`] as the process-wide singleton.
    ///
    /// # Arguments
    ///
    /// - `CborCodecEngine` - Compiled engine instance.
    ///
    /// # Returns
    ///
    /// - `Result<CborCodecEngine, CborCodecError>` - Installed engine handle or [`CborCodecError::AlreadyInitialized`].
    pub fn init_engine(engine: CborCodecEngine) -> Result<CborCodecEngine, CborCodecError> {
        GLOBAL_ENGINE
            .set(engine.clone())
            .map_err(|_: CborCodecEngine| CborCodecError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Installs one of the five enterprise presets as the process-wide singleton.
    ///
    /// # Arguments
    ///
    /// - `CborCodecPreset` - Enterprise preset identifier.
    ///
    /// # Returns
    ///
    /// - `Result<CborCodecEngine, CborCodecError>` - Installed engine handle or [`CborCodecError::AlreadyInitialized`].
    pub fn init_preset(preset: CborCodecPreset) -> Result<CborCodecEngine, CborCodecError> {
        let engine: CborCodecEngine = CborCodecEngine::from_preset(preset);
        Self::init_engine(engine)
    }

    /// Returns a cloned handle to the globally installed [`CborCodecEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<CborCodecEngine>` - Installed global engine handle.
    #[inline]
    pub fn engine() -> Option<CborCodecEngine> {
        GLOBAL_ENGINE.get().cloned()
    }

    /// Retrieves the per-request [`CborCodecSummary`] recorded on `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<CborCodecSummary>` - Recorded summary for the active request.
    #[inline]
    pub fn summary(ctx: &Context) -> Option<CborCodecSummary> {
        ctx.try_get_attribute_ref::<CborCodecSummary, &str>(CBOR_CODEC_ATTR)
            .cloned()
    }

    /// Marks the active request to bypass CBOR validation and transcoding.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    #[inline]
    pub fn bypass_request(ctx: &mut Context) {
        let mut summary: CborCodecSummary = CborCodecSummary::default();
        let _: &mut CborCodecSummary = summary
            .set_decision(CborCodecDecision::BypassManual)
            .set_status_label(CODEC_STATUS_BYPASS.to_owned())
            .set_bypassed(true);
        stash_summary_reusing_slot(ctx, summary);
    }

    /// Returns aggregated telemetry counters from the globally installed engine, or zeroes if uninitialized.
    ///
    /// # Returns
    ///
    /// - `CborCodecStats` - Aggregated global telemetry snapshot.
    #[inline]
    pub fn stats() -> CborCodecStats {
        match GLOBAL_ENGINE.get() {
            Some(engine) => engine.stats(),
            None => CborCodecStats::default(),
        }
    }
}

/// Implements [`ServerHook`] for [`CborCodecRequestHook`] (`#[request_middleware(-174)]`).
impl ServerHook for CborCodecRequestHook {
    /// Creates a zero-sized request hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous request fast path for valid, passthrough, bypassed, and monitor-only traffic.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed, or `None` when async rejection emission is required.
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Some(Status::Continue);
        };
        engine.process_request_sync(ctx)
    }

    /// Executes CBOR validation/decoding and emits frozen rejection wire responses asynchronously when blocked.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] when blocked, or [`Status::Continue`].
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Status::Continue;
        };
        engine.process_request_async(stream, ctx).await
    }
}

/// Implements [`ServerHook`] for [`CborCodecResponseHook`] (`#[response_middleware(-82)]`).
impl ServerHook for CborCodecResponseHook {
    /// Creates a zero-sized response hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous response fast path performing JSON->CBOR encoding, `Vary: Accept`, and `X-Cbor-Codec`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Some(Status::Continue);
        };
        let _: CborCodecSummary = engine.evaluate_response(ctx);
        Some(Status::Continue)
    }

    /// Executes the response hook asynchronously when invoked outside the inline sync fast path.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Status::Continue;
        };
        let _: CborCodecSummary = engine.evaluate_response(ctx);
        Status::Continue
    }
}
