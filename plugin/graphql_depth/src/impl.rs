use super::*;

/// Implements [`Display`] for [`GraphQlDepthError`].
impl Display for GraphQlDepthError {
    /// Formats a human-readable validation or initialization error message.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyInitialized => formatter.write_str(ERR_ALREADY_INITIALIZED),
            Self::InvalidPath(path) => {
                write!(formatter, "invalid graphql-depth endpoint path: {path}")
            }
            Self::InvalidFieldWeight(name) => {
                write!(formatter, "invalid graphql-depth field weight: {name}")
            }
            Self::InvalidRejectStatus(status) => {
                write!(
                    formatter,
                    "invalid graphql-depth reject status code (expected 400, 413, or 429): {status}"
                )
            }
            Self::InvalidMaxQueryBytes => formatter.write_str(ERR_INVALID_MAX_QUERY_BYTES),
            Self::InvalidMaxBatchOperations => {
                formatter.write_str(ERR_INVALID_MAX_BATCH_OPERATIONS)
            }
        }
    }
}

/// Implements [`Error`] for [`GraphQlDepthError`].
impl Error for GraphQlDepthError {}

/// Convenience constructor for [`GraphQlFieldWeight`].
impl GraphQlFieldWeight {
    /// Creates a weighted complexity multiplier rule for a GraphQL field.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Exact GraphQL field name.
    /// - `u16` - Complexity weight multiplier (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed field weight rule.
    #[must_use]
    pub fn weighted(field_name: impl Into<String>, weight: u16) -> Self {
        Self {
            field_name: field_name.into(),
            weight,
        }
    }
}

/// Implements [`Default`] for [`GraphQlDepthConfig`].
impl Default for GraphQlDepthConfig {
    /// Returns balanced production defaults protecting `/graphql`.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            enabled: true,
            action: GraphQlDepthAction::Block,
            monitor_only: false,
            paths: vec![String::from(DEFAULT_GRAPHQL_PATH)],
            path_prefixes: Vec::new(),
            allow_get_queries: true,
            max_depth: DEFAULT_MAX_DEPTH,
            max_complexity: DEFAULT_MAX_COMPLEXITY,
            max_aliases: DEFAULT_MAX_ALIASES,
            max_directives: DEFAULT_MAX_DIRECTIVES,
            max_root_fields: DEFAULT_MAX_ROOT_FIELDS,
            max_total_fields: DEFAULT_MAX_TOTAL_FIELDS,
            max_batch_operations: DEFAULT_MAX_BATCH_OPERATIONS,
            max_tokens: DEFAULT_MAX_TOKENS,
            max_query_bytes: DEFAULT_MAX_QUERY_BYTES,
            block_introspection: false,
            allow_typename: true,
            reject_malformed: true,
            field_weights: Vec::new(),
            reject_status_code: DEFAULT_REJECT_STATUS_CODE,
            too_large_status_code: DEFAULT_TOO_LARGE_STATUS_CODE,
            emit_headers: false,
        }
    }
}

/// Enterprise preset constructors for [`GraphQlDepthConfig`].
impl GraphQlDepthConfig {
    /// Strict public API preset: tight depth/complexity/alias/batch caps, introspection blocked, weighted pagination fields.
    ///
    /// # Returns
    ///
    /// - `Self` - Hardened public GraphQL API configuration.
    #[must_use]
    pub fn strict_public_api() -> Self {
        Self {
            enabled: true,
            action: GraphQlDepthAction::Block,
            monitor_only: false,
            paths: vec![String::from(DEFAULT_GRAPHQL_PATH)],
            path_prefixes: Vec::new(),
            allow_get_queries: true,
            max_depth: 6,
            max_complexity: 120,
            max_aliases: 10,
            max_directives: 15,
            max_root_fields: 8,
            max_total_fields: 80,
            max_batch_operations: 3,
            max_tokens: 2048,
            max_query_bytes: 32_768,
            block_introspection: true,
            allow_typename: true,
            reject_malformed: true,
            field_weights: vec![
                GraphQlFieldWeight::weighted(PRESET_FIELD_CONNECTIONS, 10),
                GraphQlFieldWeight::weighted(PRESET_FIELD_EDGES, 5),
                GraphQlFieldWeight::weighted(PRESET_FIELD_SEARCH, 15),
            ],
            reject_status_code: DEFAULT_REJECT_STATUS_CODE,
            too_large_status_code: DEFAULT_TOO_LARGE_STATUS_CODE,
            emit_headers: true,
        }
    }

    /// Federated GraphQL gateway preset: accommodates deeper subgraph compositions and `__typename` while bounding fan-out.
    ///
    /// # Returns
    ///
    /// - `Self` - Federated gateway configuration.
    #[must_use]
    pub fn federated_gateway() -> Self {
        Self {
            enabled: true,
            action: GraphQlDepthAction::Block,
            monitor_only: false,
            paths: vec![String::from(DEFAULT_GRAPHQL_PATH)],
            path_prefixes: Vec::new(),
            allow_get_queries: true,
            max_depth: 12,
            max_complexity: 400,
            max_aliases: 30,
            max_directives: 40,
            max_root_fields: 20,
            max_total_fields: 250,
            max_batch_operations: 10,
            max_tokens: 6144,
            max_query_bytes: 131_072,
            block_introspection: true,
            allow_typename: true,
            reject_malformed: true,
            field_weights: vec![
                GraphQlFieldWeight::weighted(PRESET_FIELD_CONNECTIONS, 8),
                GraphQlFieldWeight::weighted(PRESET_FIELD_NODES, 5),
                GraphQlFieldWeight::weighted(PRESET_FIELD_SEARCH, 12),
            ],
            reject_status_code: DEFAULT_REJECT_STATUS_CODE,
            too_large_status_code: DEFAULT_TOO_LARGE_STATUS_CODE,
            emit_headers: true,
        }
    }

    /// Anti-alias & anti-introspection preset: blocks all introspection (including `__typename`), single-op batching, and aggressive alias caps.
    ///
    /// # Returns
    ///
    /// - `Self` - Anti-alias and anti-introspection configuration.
    #[must_use]
    pub fn anti_alias_and_introspection() -> Self {
        Self {
            enabled: true,
            action: GraphQlDepthAction::Block,
            monitor_only: false,
            paths: vec![String::from(DEFAULT_GRAPHQL_PATH)],
            path_prefixes: Vec::new(),
            allow_get_queries: false,
            max_depth: 8,
            max_complexity: 200,
            max_aliases: 4,
            max_directives: 12,
            max_root_fields: 10,
            max_total_fields: 100,
            max_batch_operations: 1,
            max_tokens: 2048,
            max_query_bytes: 32_768,
            block_introspection: true,
            allow_typename: false,
            reject_malformed: true,
            field_weights: Vec::new(),
            reject_status_code: DEFAULT_REJECT_STATUS_CODE,
            too_large_status_code: DEFAULT_TOO_LARGE_STATUS_CODE,
            emit_headers: false,
        }
    }

    /// Permissive internal service preset: generous ceilings for trusted internal callers while still stopping runaway DoS queries.
    ///
    /// # Returns
    ///
    /// - `Self` - Permissive internal configuration.
    #[must_use]
    pub fn permissive_internal() -> Self {
        Self {
            enabled: true,
            action: GraphQlDepthAction::Block,
            monitor_only: false,
            paths: vec![String::from(DEFAULT_GRAPHQL_PATH)],
            path_prefixes: Vec::new(),
            allow_get_queries: true,
            max_depth: 20,
            max_complexity: 1500,
            max_aliases: 100,
            max_directives: 100,
            max_root_fields: 64,
            max_total_fields: 1000,
            max_batch_operations: 25,
            max_tokens: 16_384,
            max_query_bytes: 262_144,
            block_introspection: false,
            allow_typename: true,
            reject_malformed: true,
            field_weights: Vec::new(),
            reject_status_code: DEFAULT_REJECT_STATUS_CODE,
            too_large_status_code: DEFAULT_TOO_LARGE_STATUS_CODE,
            emit_headers: false,
        }
    }

    /// Monitor-only audit preset: evaluates full strict rules, records telemetry, and emits diagnostic headers without blocking requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Monitor-only audit configuration.
    #[must_use]
    pub fn monitor_audit() -> Self {
        let mut cfg: Self = Self::strict_public_api();
        cfg.set_monitor_only(true);
        cfg
    }
}

/// Inherent helpers for [`CompiledFieldWeights`].
impl CompiledFieldWeights {
    /// Compiles validated field complexity weights into O(1) first-byte and length bitmasks.
    ///
    /// # Arguments
    ///
    /// - `Vec<GraphQlFieldWeight>` - Configured field weight rules.
    ///
    /// # Returns
    ///
    /// - `Result<Self, GraphQlDepthError>` - Compiled matcher or [`GraphQlDepthError::InvalidFieldWeight`].
    pub(crate) fn compile(rules: Vec<GraphQlFieldWeight>) -> Result<Self, GraphQlDepthError> {
        let mut first_mask: ByteMask256 = [0; 4];
        let mut len_mask: u64 = 0;
        let mut list: Vec<(String, u32)> = Vec::with_capacity(rules.len());
        for rule in rules {
            let name: &str = rule.get_field_name().as_str();
            let weight: u16 = rule.get_weight();
            if weight == 0 || !is_valid_graphql_name(name) {
                return Err(GraphQlDepthError::InvalidFieldWeight(name.to_owned()));
            }
            list.push((name.to_owned(), u32::from(weight)));
        }
        list.sort_unstable_by(|a: &(String, u32), b: &(String, u32)| {
            a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0))
        });
        let mut deduped: Vec<(Box<str>, u32)> = Vec::with_capacity(list.len());
        for (name, weight) in list {
            if let Some(last) = deduped.last_mut()
                && last.0.as_ref() == name.as_str()
            {
                last.1 = weight;
                continue;
            }
            let bytes: &[u8] = name.as_bytes();
            mask256_insert(&mut first_mask, bytes[0]);
            len_mask |= length_mask_bit(bytes.len());
            deduped.push((name.into_boxed_str(), weight));
        }
        Ok(Self {
            first_mask,
            len_mask,
            entries: deduped.into_boxed_slice(),
        })
    }

    /// Returns the configured complexity weight for `field_name`, or `1` when unconfigured.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - GraphQL field name bytes.
    ///
    /// # Returns
    ///
    /// - `u32` - Effective field complexity weight (`>= 1`).
    #[inline(always)]
    pub(crate) fn weight_for(&self, field_name: &[u8]) -> u32 {
        let Self {
            first_mask,
            len_mask,
            entries,
        } = self;
        let len: usize = field_name.len();
        if (*len_mask & length_mask_bit(len)) == 0 {
            return 1;
        }
        if !mask256_contains(first_mask, field_name[0]) {
            return 1;
        }
        for (cand, weight) in entries.iter() {
            let cbytes: &[u8] = cand.as_bytes();
            if cbytes.len() > len {
                break;
            }
            if cbytes.len() == len && cbytes == field_name {
                return *weight;
            }
        }
        1
    }
}

/// Inherent helpers for [`GraphQlDepthEngineInner`].
impl GraphQlDepthEngineInner {
    /// Returns the calling thread's dedicated atomic telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&GraphQlDepthTelemetryStripe` - Per-thread telemetry stripe.
    #[inline(always)]
    pub(crate) fn stripe(&self) -> &GraphQlDepthTelemetryStripe {
        let Self { stripes, .. } = self;
        &stripes[current_telemetry_stripe()]
    }

    /// Reports whether `raw_path` matches a configured GraphQL endpoint path or prefix.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming HTTP request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the request targets a protected GraphQL endpoint.
    #[inline]
    pub(crate) fn matches_path(&self, raw_path: &str) -> bool {
        let Self {
            exact_has_root,
            exact_first_mask,
            exact_len_mask,
            exact_small,
            exact_set,
            prefix_has_root,
            prefix_first_mask,
            prefixes,
            ..
        } = self;
        let normalized: &str =
            if raw_path.len() > 1 && raw_path.as_bytes()[raw_path.len() - 1] == b'/' {
                let trimmed: &str = raw_path.trim_end_matches('/');
                if trimmed.is_empty() { "/" } else { trimmed }
            } else {
                raw_path
            };
        let nlen: usize = normalized.len();
        if nlen == 1 && normalized.as_bytes()[0] == b'/' {
            return *exact_has_root || *prefix_has_root;
        }
        if nlen > 1 {
            let first_after: u8 = normalized.as_bytes()[1];
            if (*exact_len_mask & length_mask_bit(nlen)) != 0
                && mask256_contains(exact_first_mask, first_after)
            {
                if let Some(set) = exact_set {
                    if set.contains(normalized) {
                        return true;
                    }
                } else {
                    for cand in exact_small.iter() {
                        if cand.as_ref() == normalized {
                            return true;
                        }
                    }
                }
            }
            if *prefix_has_root {
                return true;
            }
            if !prefixes.is_empty() && mask256_contains(prefix_first_mask, first_after) {
                for prefix in prefixes.iter() {
                    if path_matches_segment_prefix(normalized, prefix.as_ref()) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Records a violation variant in the calling thread's atomic telemetry stripe.
    ///
    /// # Arguments
    ///
    /// - `&GraphQlDepthTelemetryStripe` - Active thread telemetry stripe.
    /// - `GraphQlDepthViolation` - Violation to count.
    #[inline]
    pub(crate) fn record_violation(
        &self,
        stripe: &GraphQlDepthTelemetryStripe,
        violation: GraphQlDepthViolation,
    ) {
        let counter: &AtomicU64 = match violation {
            GraphQlDepthViolation::MaxDepthExceeded => &stripe.violations_depth,
            GraphQlDepthViolation::MaxComplexityExceeded => &stripe.violations_complexity,
            GraphQlDepthViolation::MaxAliasesExceeded => &stripe.violations_aliases,
            GraphQlDepthViolation::MaxDirectivesExceeded => &stripe.violations_directives,
            GraphQlDepthViolation::MaxRootFieldsExceeded => &stripe.violations_root_fields,
            GraphQlDepthViolation::MaxTotalFieldsExceeded => &stripe.violations_total_fields,
            GraphQlDepthViolation::MaxBatchOperationsExceeded => &stripe.violations_batch,
            GraphQlDepthViolation::IntrospectionBlocked => &stripe.violations_introspection,
            GraphQlDepthViolation::MaxTokensExceeded => &stripe.violations_tokens,
            GraphQlDepthViolation::MaxQueryBytesExceeded => &stripe.violations_query_bytes,
            GraphQlDepthViolation::CyclicFragmentDetected => &stripe.violations_cyclic_fragment,
            GraphQlDepthViolation::MalformedQuery => &stripe.violations_malformed,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Evaluates an incoming HTTP request, updates telemetry and `Context` summary, and signals whether async rejection is required.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Mutable HTTP request context.
    ///
    /// # Returns
    ///
    /// - `(GraphQlDepthSummary, Option<GraphQlDepthViolation>)` - Recorded summary and pending blocking violation if `Action::Block` triggered.
    pub(crate) fn evaluate_request_internal(
        &self,
        ctx: &mut Context,
    ) -> (GraphQlDepthSummary, Option<GraphQlDepthViolation>) {
        let Self {
            enabled,
            action,
            monitor_only,
            allow_get_queries,
            ..
        } = self;
        let stripe: &GraphQlDepthTelemetryStripe = self.stripe();
        if !*enabled {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            let summary: GraphQlDepthSummary = GraphQlDepthSummary {
                decision: GraphQlDepthDecision::Skipped,
                monitor_only: *monitor_only,
                ..GraphQlDepthSummary::default()
            };
            return (summary, None);
        }
        if is_request_bypassed(ctx) {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            let summary: GraphQlDepthSummary = GraphQlDepthSummary {
                decision: GraphQlDepthDecision::Bypassed,
                monitor_only: *monitor_only,
                bypassed: true,
                ..GraphQlDepthSummary::default()
            };
            store_summary_reusing_slot(ctx, summary);
            return (summary, None);
        }
        let path_matches: bool = self.matches_path(ctx.get_request().get_path().as_str());
        if !path_matches {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            let summary: GraphQlDepthSummary = GraphQlDepthSummary {
                decision: GraphQlDepthDecision::Skipped,
                monitor_only: *monitor_only,
                ..GraphQlDepthSummary::default()
            };
            return (summary, None);
        }
        let transport: Option<GraphQlTransportKind> =
            detect_transport_kind(ctx.get_request(), *allow_get_queries);
        let Some(kind) = transport else {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            let summary: GraphQlDepthSummary = GraphQlDepthSummary {
                decision: GraphQlDepthDecision::Skipped,
                monitor_only: *monitor_only,
                ..GraphQlDepthSummary::default()
            };
            return (summary, None);
        };
        let metrics_opt: Option<GraphQlQueryMetrics> = match kind {
            GraphQlTransportKind::PostJson => Some(analyze_json_payload_bytes(
                self,
                ctx.get_request().get_body().as_slice(),
            )),
            GraphQlTransportKind::PostRawGraphQl => Some(analyze_graphql_document(
                self,
                ctx.get_request().get_body().as_slice(),
            )),
            GraphQlTransportKind::GetQueryParam => {
                analyze_get_query_request(self, ctx.get_request())
            }
        };
        let Some(metrics) = metrics_opt else {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            let summary: GraphQlDepthSummary = GraphQlDepthSummary {
                decision: GraphQlDepthDecision::Skipped,
                monitor_only: *monitor_only,
                ..GraphQlDepthSummary::default()
            };
            return (summary, None);
        };
        stripe
            .total_query_bytes_scanned
            .fetch_add(u64::from(metrics.get_query_bytes()), Ordering::Relaxed);
        let violation: Option<GraphQlDepthViolation> = metrics.get_violation();
        let mut pending_block: Option<GraphQlDepthViolation> = None;
        let decision: GraphQlDepthDecision = match violation {
            None => {
                stripe.allowed.fetch_add(1, Ordering::Relaxed);
                GraphQlDepthDecision::Allowed
            }
            Some(v) => {
                self.record_violation(stripe, v);
                if *monitor_only {
                    stripe.monitored.fetch_add(1, Ordering::Relaxed);
                    GraphQlDepthDecision::Monitored
                } else if *action == GraphQlDepthAction::TagOnly {
                    stripe.tagged.fetch_add(1, Ordering::Relaxed);
                    GraphQlDepthDecision::Tagged
                } else {
                    stripe.blocked.fetch_add(1, Ordering::Relaxed);
                    pending_block = Some(v);
                    GraphQlDepthDecision::Blocked
                }
            }
        };
        let summary: GraphQlDepthSummary = GraphQlDepthSummary {
            decision,
            violation,
            max_depth: metrics.get_max_depth(),
            complexity: metrics.get_complexity(),
            aliases: metrics.get_aliases(),
            directives: metrics.get_directives(),
            root_fields: metrics.get_root_fields(),
            total_fields: metrics.get_total_fields(),
            token_count: metrics.get_token_count(),
            batch_operations: metrics.get_batch_operations(),
            query_bytes: metrics.get_query_bytes(),
            monitor_only: *monitor_only,
            bypassed: false,
        };
        store_summary_reusing_slot(ctx, summary);
        (summary, pending_block)
    }

    /// Emits a GraphQL-spec-compliant rejection response using pre-frozen HTTP/1.1 wire frames with H2/H3 fallback.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Mutable HTTP request context.
    /// - `GraphQlDepthViolation` - Violation triggering rejection.
    #[cold]
    #[inline(never)]
    pub(crate) async fn emit_rejection(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        violation: GraphQlDepthViolation,
    ) {
        let Self {
            reject_status_code,
            too_large_status_code,
            frozen_wire_full,
            frozen_wire_head,
            ..
        } = self;
        let idx: usize = violation_index(violation);
        let status: usize = if violation == GraphQlDepthViolation::MaxQueryBytesExceeded {
            *too_large_status_code
        } else {
            *reject_status_code
        };
        let is_head: bool = ctx.get_request().get_method().is_head();
        let is_h1: bool = ctx.get_request().get_version().is_http1_1();
        if is_h1 && ctx.get_response().get_headers().is_empty() {
            let wire: &[u8] = if is_head {
                frozen_wire_head[idx].as_ref()
            } else {
                frozen_wire_full[idx].as_ref()
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let body: &str = violation_body(violation);
        let response: &mut Response = ctx.get_mut_response();
        response.set_status_code(status);
        response.set_reason_phrase(reject_status_reason(status));
        upsert_response_header_fast(
            response.get_mut_headers(),
            CONTENT_TYPE,
            CONTENT_TYPE_GRAPHQL_JSON,
        );
        if is_head {
            response.set_body(Vec::new());
            let _: Result<(), ResponseError> = stream.try_send_response_head(response).await;
        } else {
            response.set_body(body);
            let _: Result<(), ResponseError> = stream.try_send_response(response).await;
        }
    }

    /// Stamps `X-GraphQL-*` diagnostic response headers when enabled or when the request was tagged.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Mutable HTTP request context.
    #[inline]
    pub(crate) fn apply_response_headers(&self, ctx: &mut Context) {
        let Self {
            enabled,
            emit_headers,
            action,
            ..
        } = self;
        if !*enabled {
            return;
        }
        if !*emit_headers && *action != GraphQlDepthAction::TagOnly {
            return;
        }
        let Some(summary) = read_summary_attr(ctx) else {
            return;
        };
        if summary.get_decision() == GraphQlDepthDecision::Skipped
            || summary.get_decision() == GraphQlDepthDecision::Bypassed
        {
            return;
        }
        let mut depth_buf: U32StackBuf = [MaybeUninit::uninit(); U32_STACK_BUF_LEN];
        let mut comp_buf: U32StackBuf = [MaybeUninit::uninit(); U32_STACK_BUF_LEN];
        let mut alias_buf: U32StackBuf = [MaybeUninit::uninit(); U32_STACK_BUF_LEN];
        let depth_str: &str = format_u32_stack(u32::from(summary.get_max_depth()), &mut depth_buf);
        let comp_str: &str = format_u32_stack(summary.get_complexity(), &mut comp_buf);
        let alias_str: &str = format_u32_stack(u32::from(summary.get_aliases()), &mut alias_buf);
        let dec_str: &str = decision_label(summary.get_decision());
        let headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
        upsert_response_header_fast(headers, HEADER_X_GRAPHQL_DEPTH, depth_str);
        upsert_response_header_fast(headers, HEADER_X_GRAPHQL_COMPLEXITY, comp_str);
        upsert_response_header_fast(headers, HEADER_X_GRAPHQL_ALIASES, alias_str);
        upsert_response_header_fast(headers, HEADER_X_GRAPHQL_DECISION, dec_str);
    }
}

/// Public API implementation for [`GraphQlDepthEngine`].
impl GraphQlDepthEngine {
    /// Compiles and validates a [`GraphQlDepthConfig`] into an immutable zero-allocation engine.
    ///
    /// # Arguments
    ///
    /// - `GraphQlDepthConfig` - Declarative GraphQL depth/complexity configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, GraphQlDepthError>` - Compiled engine or validation error.
    pub fn new(config: GraphQlDepthConfig) -> Result<Self, GraphQlDepthError> {
        if config.get_max_query_bytes() < MIN_MAX_QUERY_BYTES {
            return Err(GraphQlDepthError::InvalidMaxQueryBytes);
        }
        if config.get_max_batch_operations() == 0 {
            return Err(GraphQlDepthError::InvalidMaxBatchOperations);
        }
        let reject_status: usize = config.get_reject_status_code();
        if !is_allowed_reject_status(reject_status) {
            return Err(GraphQlDepthError::InvalidRejectStatus(reject_status));
        }
        let too_large_status: usize = config.get_too_large_status_code();
        if !is_allowed_reject_status(too_large_status) {
            return Err(GraphQlDepthError::InvalidRejectStatus(too_large_status));
        }
        let mut exact_norm: Vec<String> = Vec::with_capacity(config.get_paths().len());
        for raw_path in config.get_paths().iter() {
            exact_norm.push(normalize_endpoint_path(raw_path.as_str())?);
        }
        exact_norm.sort_unstable();
        exact_norm.dedup();
        let mut exact_has_root: bool = false;
        let mut exact_first_mask: ByteMask256 = [0; 4];
        let mut exact_len_mask: u64 = 0;
        let mut exact_non_root: Vec<String> = Vec::with_capacity(exact_norm.len());
        for p in exact_norm {
            if p.as_str() == "/" {
                exact_has_root = true;
            } else {
                mask256_insert(&mut exact_first_mask, p.as_bytes()[1]);
                exact_len_mask |= length_mask_bit(p.len());
                exact_non_root.push(p);
            }
        }
        let (exact_small, exact_set): (Box<[Box<str>]>, Option<HashSetXxHash3_64<String>>) =
            if exact_non_root.len() <= SMALL_PATH_LIMIT {
                let small: Vec<Box<str>> = exact_non_root
                    .into_iter()
                    .map(|s: String| s.into_boxed_str())
                    .collect();
                (small.into_boxed_slice(), None)
            } else {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                set.reserve(exact_non_root.len());
                for p in exact_non_root {
                    set.insert(p);
                }
                (Box::new([]), Some(set))
            };
        let mut prefix_norm: Vec<String> = Vec::with_capacity(config.get_path_prefixes().len());
        for raw_pref in config.get_path_prefixes().iter() {
            prefix_norm.push(normalize_endpoint_path(raw_pref.as_str())?);
        }
        prefix_norm.sort_unstable();
        prefix_norm.dedup();
        let mut prefix_has_root: bool = false;
        let mut prefix_first_mask: ByteMask256 = [0; 4];
        let mut prefix_non_root: Vec<Box<str>> = Vec::with_capacity(prefix_norm.len());
        for pref in prefix_norm {
            if pref.as_str() == "/" {
                prefix_has_root = true;
            } else {
                mask256_insert(&mut prefix_first_mask, pref.as_bytes()[1]);
                prefix_non_root.push(pref.into_boxed_str());
            }
        }
        let field_weights: CompiledFieldWeights =
            CompiledFieldWeights::compile(config.get_field_weights().clone())?;
        let frozen_wire_full: FrozenWireTable = from_fn(|idx: usize| {
            let v: GraphQlDepthViolation = violation_from_index(idx);
            let status: usize = if v == GraphQlDepthViolation::MaxQueryBytesExceeded {
                too_large_status
            } else {
                reject_status
            };
            build_frozen_wire_frame(status, violation_body(v), false)
        });
        let frozen_wire_head: FrozenWireTable = from_fn(|idx: usize| {
            let v: GraphQlDepthViolation = violation_from_index(idx);
            let status: usize = if v == GraphQlDepthViolation::MaxQueryBytesExceeded {
                too_large_status
            } else {
                reject_status
            };
            build_frozen_wire_frame(status, violation_body(v), true)
        });
        let inner: GraphQlDepthEngineInner = GraphQlDepthEngineInner {
            enabled: config.get_enabled(),
            action: config.get_action(),
            monitor_only: config.get_monitor_only(),
            allow_get_queries: config.get_allow_get_queries(),
            max_depth: if config.get_max_depth() == 0 {
                u16::MAX
            } else {
                config.get_max_depth()
            },
            max_complexity: if config.get_max_complexity() == 0 {
                u32::MAX
            } else {
                config.get_max_complexity()
            },
            max_aliases: if config.get_max_aliases() == 0 {
                u16::MAX
            } else {
                config.get_max_aliases()
            },
            max_directives: if config.get_max_directives() == 0 {
                u16::MAX
            } else {
                config.get_max_directives()
            },
            max_root_fields: if config.get_max_root_fields() == 0 {
                u16::MAX
            } else {
                config.get_max_root_fields()
            },
            max_total_fields: if config.get_max_total_fields() == 0 {
                u32::MAX
            } else {
                config.get_max_total_fields()
            },
            max_batch_operations: config.get_max_batch_operations(),
            max_tokens: if config.get_max_tokens() == 0 {
                u32::MAX
            } else {
                config.get_max_tokens()
            },
            max_query_bytes: config.get_max_query_bytes(),
            block_introspection: config.get_block_introspection(),
            allow_typename: config.get_allow_typename(),
            reject_malformed: config.get_reject_malformed(),
            emit_headers: config.get_emit_headers(),
            reject_status_code: reject_status,
            too_large_status_code: too_large_status,
            exact_has_root,
            exact_first_mask,
            exact_len_mask,
            exact_small,
            exact_set,
            prefix_has_root,
            prefix_first_mask,
            prefixes: prefix_non_root.into_boxed_slice(),
            field_weights,
            frozen_wire_full,
            frozen_wire_head,
            stripes: from_fn(|_: usize| GraphQlDepthTelemetryStripe::default()),
        };
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    /// Synchronously analyzes one raw GraphQL query document string without allocating an AST.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw GraphQL document text.
    ///
    /// # Returns
    ///
    /// - `GraphQlQueryMetrics` - Observed structural metrics and first violation, if any.
    #[must_use]
    pub fn analyze_query(&self, query: &str) -> GraphQlQueryMetrics {
        let Self { inner } = self;
        analyze_graphql_document(inner.as_ref(), query.as_bytes())
    }

    /// Synchronously analyzes a GraphQL HTTP `application/json` body (single operation or JSON batch array).
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw HTTP JSON payload bytes.
    ///
    /// # Returns
    ///
    /// - `GraphQlQueryMetrics` - Aggregated structural metrics and first violation, if any.
    #[must_use]
    pub fn analyze_json_payload(&self, body: &[u8]) -> GraphQlQueryMetrics {
        let Self { inner } = self;
        analyze_json_payload_bytes(inner.as_ref(), body)
    }

    /// Evaluates an HTTP request context synchronously, updating telemetry and stashing [`GraphQlDepthSummary`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Mutable HTTP request context.
    ///
    /// # Returns
    ///
    /// - `GraphQlDepthSummary` - Per-request decision and structural metrics.
    pub fn evaluate_request(&self, ctx: &mut Context) -> GraphQlDepthSummary {
        let Self { inner } = self;
        let (summary, _): (GraphQlDepthSummary, Option<GraphQlDepthViolation>) =
            inner.evaluate_request_internal(ctx);
        summary
    }

    /// Applies `X-GraphQL-*` diagnostic headers to the outbound response when configured.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Mutable HTTP request context.
    pub fn apply_response(&self, ctx: &mut Context) {
        let Self { inner } = self;
        inner.apply_response_headers(ctx);
    }

    /// Aggregates lock-free atomic telemetry across all 32 cache-line-isolated stripes.
    ///
    /// # Returns
    ///
    /// - `GraphQlDepthStats` - Point-in-time telemetry snapshot.
    #[must_use]
    pub fn stats(&self) -> GraphQlDepthStats {
        let Self { inner } = self;
        let mut allowed: u64 = 0;
        let mut bypassed: u64 = 0;
        let mut skipped: u64 = 0;
        let mut blocked: u64 = 0;
        let mut tagged: u64 = 0;
        let mut monitored: u64 = 0;
        let mut violations_depth: u64 = 0;
        let mut violations_complexity: u64 = 0;
        let mut violations_aliases: u64 = 0;
        let mut violations_directives: u64 = 0;
        let mut violations_root_fields: u64 = 0;
        let mut violations_total_fields: u64 = 0;
        let mut violations_batch: u64 = 0;
        let mut violations_introspection: u64 = 0;
        let mut violations_tokens: u64 = 0;
        let mut violations_query_bytes: u64 = 0;
        let mut violations_cyclic_fragment: u64 = 0;
        let mut violations_malformed: u64 = 0;
        let mut total_query_bytes_scanned: u64 = 0;
        for stripe in inner.stripes.iter() {
            allowed += stripe.allowed.load(Ordering::Relaxed);
            bypassed += stripe.bypassed.load(Ordering::Relaxed);
            skipped += stripe.skipped.load(Ordering::Relaxed);
            blocked += stripe.blocked.load(Ordering::Relaxed);
            tagged += stripe.tagged.load(Ordering::Relaxed);
            monitored += stripe.monitored.load(Ordering::Relaxed);
            violations_depth += stripe.violations_depth.load(Ordering::Relaxed);
            violations_complexity += stripe.violations_complexity.load(Ordering::Relaxed);
            violations_aliases += stripe.violations_aliases.load(Ordering::Relaxed);
            violations_directives += stripe.violations_directives.load(Ordering::Relaxed);
            violations_root_fields += stripe.violations_root_fields.load(Ordering::Relaxed);
            violations_total_fields += stripe.violations_total_fields.load(Ordering::Relaxed);
            violations_batch += stripe.violations_batch.load(Ordering::Relaxed);
            violations_introspection += stripe.violations_introspection.load(Ordering::Relaxed);
            violations_tokens += stripe.violations_tokens.load(Ordering::Relaxed);
            violations_query_bytes += stripe.violations_query_bytes.load(Ordering::Relaxed);
            violations_cyclic_fragment += stripe.violations_cyclic_fragment.load(Ordering::Relaxed);
            violations_malformed += stripe.violations_malformed.load(Ordering::Relaxed);
            total_query_bytes_scanned += stripe.total_query_bytes_scanned.load(Ordering::Relaxed);
        }
        let total_requests: u64 = allowed + bypassed + skipped + blocked + tagged + monitored;
        GraphQlDepthStats {
            total_requests,
            allowed,
            bypassed,
            skipped,
            blocked,
            tagged,
            monitored,
            violations_depth,
            violations_complexity,
            violations_aliases,
            violations_directives,
            violations_root_fields,
            violations_total_fields,
            violations_batch,
            violations_introspection,
            violations_tokens,
            violations_query_bytes,
            violations_cyclic_fragment,
            violations_malformed,
            total_query_bytes_scanned,
        }
    }
}

/// Process-wide lifecycle and [`Context`] helper API for [`GraphQlDepthPlugin`].
impl GraphQlDepthPlugin {
    /// Initializes the process-wide GraphQL depth guard singleton once.
    ///
    /// # Arguments
    ///
    /// - `GraphQlDepthConfig` - Declarative GraphQL depth/complexity configuration.
    ///
    /// # Returns
    ///
    /// - `Result<GraphQlDepthEngine, GraphQlDepthError>` - Cloneable engine handle or error.
    pub fn init(config: GraphQlDepthConfig) -> Result<GraphQlDepthEngine, GraphQlDepthError> {
        let engine: GraphQlDepthEngine = GraphQlDepthEngine::new(config)?;
        GRAPHQL_DEPTH_ENGINE
            .set(engine.clone())
            .map_err(|_: GraphQlDepthEngine| GraphQlDepthError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a clone of the process-wide [`GraphQlDepthEngine`] if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<GraphQlDepthEngine>` - Active engine handle, or `None`.
    #[must_use]
    pub fn engine() -> Option<GraphQlDepthEngine> {
        GRAPHQL_DEPTH_ENGINE.get().cloned()
    }

    /// Reports whether [`GraphQlDepthPlugin::init`] has succeeded.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when initialized.
    #[must_use]
    pub fn is_initialized() -> bool {
        GRAPHQL_DEPTH_ENGINE.get().is_some()
    }

    /// Returns aggregated telemetry from the initialized process-wide engine, if any.
    ///
    /// # Returns
    ///
    /// - `Option<GraphQlDepthStats>` - Telemetry snapshot, or `None` when uninitialized.
    #[must_use]
    pub fn stats() -> Option<GraphQlDepthStats> {
        GRAPHQL_DEPTH_ENGINE.get().map(GraphQlDepthEngine::stats)
    }

    /// Returns the per-request [`GraphQlDepthSummary`] stashed in `ctx`, if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - HTTP request context.
    ///
    /// # Returns
    ///
    /// - `Option<GraphQlDepthSummary>` - Stashed summary, or `None`.
    #[must_use]
    pub fn get_summary(ctx: &Context) -> Option<GraphQlDepthSummary> {
        read_summary_attr(ctx)
    }

    /// Opts the current request out of GraphQL depth and complexity enforcement.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Mutable HTTP request context.
    pub fn bypass_request(ctx: &mut Context) {
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
            for (k, v) in attrs.iter_mut() {
                if k.as_str() == ATTR_BYPASS_MAP_KEY {
                    *v = Arc::new(true);
                    return;
                }
            }
        }
        attrs.insert(ATTR_BYPASS_MAP_KEY.to_owned(), Arc::new(true));
    }
}

/// Implements [`ServerHook`] for [`GraphQlDepthRequestHook`] (`#[request_middleware(-167)]`).
impl ServerHook for GraphQlDepthRequestHook {
    /// Constructs a new stateless request hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Mutable HTTP request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous hot path; defers to async `handle` only when emitting a blocking rejection response.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Mutable HTTP request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` on allow/skip/tag/monitor, or `None` to emit rejection asynchronously.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GRAPHQL_DEPTH_ENGINE.get() else {
            return Some(Status::Continue);
        };
        let (_, pending): (GraphQlDepthSummary, Option<GraphQlDepthViolation>) =
            engine.inner.evaluate_request_internal(ctx);
        if let Some(violation) = pending {
            store_pending_reject_reusing_slot(ctx, violation);
            return None;
        }
        Some(Status::Continue)
    }

    /// Asynchronous fallback emitting the pre-frozen GraphQL JSON rejection response and rejecting the pipeline.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Mutable HTTP request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending the error envelope, or `Status::Continue`.
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GRAPHQL_DEPTH_ENGINE.get() else {
            return Status::Continue;
        };
        if let Some(violation) = take_pending_reject_reusing_slot(ctx) {
            engine.inner.emit_rejection(stream, ctx, violation).await;
            return Status::Reject;
        }
        let (_, pending): (GraphQlDepthSummary, Option<GraphQlDepthViolation>) =
            engine.inner.evaluate_request_internal(ctx);
        if let Some(violation) = pending {
            engine.inner.emit_rejection(stream, ctx, violation).await;
            return Status::Reject;
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`GraphQlDepthResponseHook`] (`#[response_middleware(-72)]`).
impl ServerHook for GraphQlDepthResponseHook {
    /// Constructs a new stateless response hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Mutable HTTP request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous hot path stamping `X-GraphQL-*` diagnostic headers when configured.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Mutable HTTP request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GRAPHQL_DEPTH_ENGINE.get() {
            engine.inner.apply_response_headers(ctx);
        }
        Some(Status::Continue)
    }

    /// Async wrapper delegating to the synchronous response header stamper.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Mutable HTTP request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
