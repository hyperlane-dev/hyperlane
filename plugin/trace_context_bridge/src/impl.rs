use super::*;

/// Implements [`Display`] for [`TraceContextBridgeError`].
impl Display for TraceContextBridgeError {
    /// Formats a human-readable configuration or lifecycle error message.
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
            Self::InvalidSampleRate(_) => formatter.write_str(ERR_INVALID_SAMPLE_RATE),
            Self::EmptyPrecedence => formatter.write_str(ERR_EMPTY_PRECEDENCE),
            Self::InvalidPath(path) => write!(formatter, "{ERR_INVALID_PATH}{path}"),
            Self::InvalidHeaderName(name) => write!(formatter, "{ERR_INVALID_HEADER_NAME}{name}"),
            Self::InvalidTracestateEntry => formatter.write_str(ERR_INVALID_TRACESTATE_ENTRY),
            Self::InvalidTracestateLimits => formatter.write_str(ERR_INVALID_TRACESTATE_LIMITS),
            Self::AlreadyInitialized => formatter.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`TraceContextBridgeError`].
impl Error for TraceContextBridgeError {}

/// Helper methods for [`TraceFormat`].
impl TraceFormat {
    /// Returns the canonical lowercase label for this wire tracing format.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Machine-readable format identifier.
    #[inline(always)]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::W3c => SRC_W3C,
            Self::B3Single => SRC_B3_SINGLE,
            Self::B3Multi => SRC_B3_MULTI,
            Self::AwsXRay => SRC_AWS_XRAY,
            Self::GcpCloudTrace => SRC_GCP,
            Self::Datadog => SRC_DATADOG,
        }
    }

    /// Returns the single-bit `FORMAT_MASK_*` flag corresponding to this wire format.
    ///
    /// # Returns
    ///
    /// - `u8` - Bitmask flag.
    #[inline(always)]
    pub fn mask_bit(&self) -> u8 {
        match self {
            Self::W3c => FORMAT_MASK_W3C,
            Self::B3Single => FORMAT_MASK_B3_SINGLE,
            Self::B3Multi => FORMAT_MASK_B3_MULTI,
            Self::AwsXRay => FORMAT_MASK_AWS_XRAY,
            Self::GcpCloudTrace => FORMAT_MASK_GCP,
            Self::Datadog => FORMAT_MASK_DATADOG,
        }
    }
}

/// Helper methods for [`TraceOrigin`].
impl TraceOrigin {
    /// Returns a compact lowercase label describing the origin of the resolved trace context.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Format name, `"generated"`, or `"none"`.
    #[inline(always)]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Extracted(fmt) => fmt.as_str(),
            Self::Generated => SRC_GENERATED,
            Self::None => SRC_NONE,
        }
    }
}

/// Implements [`Default`] for [`TraceContextBridgeConfig`].
impl Default for TraceContextBridgeConfig {
    /// Builds a W3C-first default configuration translating all major formats into canonical W3C `traceparent`.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            precedence: vec![
                TraceFormat::W3c,
                TraceFormat::B3Single,
                TraceFormat::B3Multi,
                TraceFormat::AwsXRay,
                TraceFormat::GcpCloudTrace,
                TraceFormat::Datadog,
            ],
            emit_formats_mask: FORMAT_MASK_W3C,
            sample_rate_bps: MAX_SAMPLE_RATE_BPS,
            generate_root_if_missing: true,
            advance_span_id: false,
            tracestate_vendor_entry: None,
            max_tracestate_members: DEFAULT_MAX_TRACESTATE_MEMBERS,
            max_tracestate_bytes: DEFAULT_MAX_TRACESTATE_BYTES,
            echo_traceparent: true,
            echo_trace_id_header: Some(DEFAULT_TRACE_ID_HEADER.to_owned()),
            echo_source_header: false,
            monitor_only: false,
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
        }
    }
}

/// Fluent builders and five enterprise presets for [`TraceContextBridgeConfig`].
impl TraceContextBridgeConfig {
    /// Enterprise preset #1: Canonical W3C service-mesh configuration echoing `traceparent` and `x-trace-id` while excluding health/metrics paths.
    ///
    /// # Returns
    ///
    /// - `Self` - W3C canonical mesh preset.
    pub fn w3c_canonical_mesh() -> Self {
        Self::default()
            .with_excluded_paths([PATH_HEALTHZ, PATH_READYZ, PATH_METRICS])
            .with_echo_source_header(true)
    }

    /// Enterprise preset #2: AWS ALB / API Gateway X-Ray ingress translated bidirectionally to W3C `traceparent` and `X-Amzn-Trace-Id`.
    ///
    /// # Returns
    ///
    /// - `Self` - AWS X-Ray to W3C bridge preset.
    pub fn aws_xray_to_w3c() -> Self {
        Self::default()
            .with_precedence([
                TraceFormat::AwsXRay,
                TraceFormat::W3c,
                TraceFormat::B3Single,
                TraceFormat::B3Multi,
            ])
            .with_emit_formats_mask(FORMAT_MASK_W3C | FORMAT_MASK_AWS_XRAY)
            .with_excluded_paths([PATH_HEALTHZ, PATH_READYZ])
    }

    /// Enterprise preset #3: GCP Cloud Load Balancer `X-Cloud-Trace-Context` ingress bridged to W3C `traceparent` and GCP propagation.
    ///
    /// # Returns
    ///
    /// - `Self` - GCP to W3C bridge preset.
    pub fn gcp_to_w3c() -> Self {
        Self::default()
            .with_precedence([
                TraceFormat::GcpCloudTrace,
                TraceFormat::W3c,
                TraceFormat::B3Single,
                TraceFormat::B3Multi,
            ])
            .with_emit_formats_mask(FORMAT_MASK_W3C | FORMAT_MASK_GCP)
            .with_excluded_paths([PATH_HEALTHZ, PATH_READYZ])
    }

    /// Enterprise preset #4: Datadog and Zipkin B3 polyglot bridge with 10% deterministic `XxHash3_64` head sampling on undecided/root ingress.
    ///
    /// # Returns
    ///
    /// - `Self` - Datadog/B3 bridge preset.
    pub fn datadog_b3_bridge() -> Self {
        Self::default()
            .with_precedence([
                TraceFormat::Datadog,
                TraceFormat::B3Single,
                TraceFormat::B3Multi,
                TraceFormat::W3c,
            ])
            .with_emit_formats_mask((FORMAT_MASK_W3C | FORMAT_MASK_B3_SINGLE) | FORMAT_MASK_DATADOG)
            .with_sample_rate_bps(1_000)
            .with_echo_traceparent(false)
            .with_echo_trace_id_header(Some(DEFAULT_TRACE_ID_HEADER.to_owned()))
    }

    /// Enterprise preset #5: Non-mutating monitor-audit mode extracting all formats, attaching [`TraceContextSummary`], and tracking telemetry.
    ///
    /// # Returns
    ///
    /// - `Self` - Monitor audit preset.
    pub fn monitor_audit() -> Self {
        Self::default()
            .with_monitor_only(true)
            .with_generate_root_if_missing(false)
            .with_echo_traceparent(false)
            .with_echo_trace_id_header(None)
    }

    /// Sets the ordered inbound trace format precedence.
    ///
    /// # Arguments
    ///
    /// - `I` - Ordered sequence of [`TraceFormat`] values.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_precedence<I>(mut self, formats: I) -> Self
    where
        I: IntoIterator<Item = TraceFormat>,
    {
        self.set_precedence(formats.into_iter().collect());
        self
    }

    /// Sets the outbound wire propagation bitmask (`FORMAT_MASK_*`).
    ///
    /// # Arguments
    ///
    /// - `u8` - Bitwise OR of `FORMAT_MASK_*` flags.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_formats_mask(mut self, mask: u8) -> Self {
        self.set_emit_formats_mask(mask);
        self
    }

    /// Sets deterministic probabilistic head sampling basis points (`0..=10_000`).
    ///
    /// # Arguments
    ///
    /// - `u16` - Sampling rate in basis points (`10_000` = 100%).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_sample_rate_bps(mut self, bps: u16) -> Self {
        self.set_sample_rate_bps(bps);
        self
    }

    /// Enables or disables generating a fresh 128-bit trace ID and 64-bit span ID when no inbound trace exists.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to generate root trace contexts.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_generate_root_if_missing(mut self, enabled: bool) -> Self {
        self.set_generate_root_if_missing(enabled);
        self
    }

    /// Enables or disables minting a fresh child 64-bit `span_id` on ingress while preserving `parent_span_id`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to advance span IDs per hop.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_advance_span_id(mut self, enabled: bool) -> Self {
        self.set_advance_span_id(enabled);
        self
    }

    /// Configures a vendor `key=value` entry prepended and deduplicated in W3C `tracestate`.
    ///
    /// # Arguments
    ///
    /// - `K` - Vendor key.
    /// - `V` - Vendor value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_tracestate_vendor_entry<K, V>(mut self, key: K, value: V) -> Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        self.set_tracestate_vendor_entry(Some((key.into(), value.into())));
        self
    }

    /// Sets maximum list members and maximum bytes retained in W3C `tracestate`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum `tracestate` members (`>= 1`).
    /// - `usize` - Maximum `tracestate` byte length (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_tracestate_limits(mut self, max_members: usize, max_bytes: usize) -> Self {
        self.set_max_tracestate_members(max_members)
            .set_max_tracestate_bytes(max_bytes);
        self
    }

    /// Enables or disables echoing canonical W3C `traceparent` on HTTP responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to emit `traceparent` on responses.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_echo_traceparent(mut self, enabled: bool) -> Self {
        self.set_echo_traceparent(enabled);
        self
    }

    /// Configures the optional response header name echoing the 32-hex `trace_id`.
    ///
    /// # Arguments
    ///
    /// - `Option<String>` - Header name (for example `Some("x-trace-id".to_owned())`), or `None`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_echo_trace_id_header(mut self, header: Option<String>) -> Self {
        self.set_echo_trace_id_header(header);
        self
    }

    /// Enables or disables echoing `x-trace-bridge-source` on HTTP responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to emit the diagnostic source header.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_echo_source_header(mut self, enabled: bool) -> Self {
        self.set_echo_source_header(enabled);
        self
    }

    /// Enables or disables non-mutating `monitor_only` mode.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to suppress request and response header mutations.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_monitor_only(mut self, enabled: bool) -> Self {
        self.set_monitor_only(enabled);
        self
    }

    /// Sets exact paths excluded from trace context bridging.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of exact route paths starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_excluded_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_excluded_paths(paths.into_iter().map(Into::into).collect());
        self
    }

    /// Sets segment-bounded path prefixes excluded from trace context bridging.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of route prefixes starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_excluded_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_excluded_prefixes(prefixes.into_iter().map(Into::into).collect());
        self
    }
}

/// Formatting and extraction helpers for [`TraceContextSummary`].
impl TraceContextSummary {
    /// Retrieves a cloned [`TraceContextSummary`] attached to `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Attached summary, or `None`.
    #[inline]
    pub fn from_context(ctx: &Context) -> Option<Self> {
        get_trace_summary_ref(ctx).cloned()
    }

    /// Formats this trace context as a Zipkin B3 single header (`<32hex>-<16hex>-<0|1>`).
    ///
    /// # Returns
    ///
    /// - `String` - Formatted B3 single header string (empty when [`TraceOrigin::None`]).
    pub fn format_b3_single(&self) -> String {
        if self.get_origin() == TraceOrigin::None {
            return String::new();
        }
        let (buf, len): ([u8; GCP_STACK_CAP], usize) =
            format_b3_single_stack(self.get_trace_id(), self.get_span_id(), self.get_sampled());
        unsafe { from_utf8_unchecked(&buf[..len]) }.to_owned()
    }

    /// Formats this trace context as an AWS X-Ray header (`Root=1-<8>-<24>;Parent=<16>;Sampled=<0|1>`).
    ///
    /// # Returns
    ///
    /// - `String` - Formatted AWS X-Ray header string (empty when [`TraceOrigin::None`]).
    pub fn format_aws_xray(&self) -> String {
        if self.get_origin() == TraceOrigin::None {
            return String::new();
        }
        let (buf, len): ([u8; AWS_XRAY_STACK_CAP], usize) =
            format_aws_xray_stack(self.get_trace_id(), self.get_span_id(), self.get_sampled());
        unsafe { from_utf8_unchecked(&buf[..len]) }.to_owned()
    }

    /// Formats this trace context as a GCP `X-Cloud-Trace-Context` header (`<32hex>/<dec-span>;o=<0|1>`).
    ///
    /// # Returns
    ///
    /// - `String` - Formatted GCP Cloud Trace header string (empty when [`TraceOrigin::None`]).
    pub fn format_gcp_cloud_trace(&self) -> String {
        if self.get_origin() == TraceOrigin::None {
            return String::new();
        }
        let (buf, len): ([u8; GCP_STACK_CAP], usize) =
            format_gcp_stack(self.get_trace_id(), self.get_span_id(), self.get_sampled());
        unsafe { from_utf8_unchecked(&buf[..len]) }.to_owned()
    }
}

/// Core compiled multi-vendor trace context translator engine.
impl TraceContextBridgeEngine {
    /// Validates and compiles a [`TraceContextBridgeConfig`] into an immutable [`TraceContextBridgeEngine`].
    ///
    /// # Arguments
    ///
    /// - `TraceContextBridgeConfig` - Declarative bridge configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, TraceContextBridgeError>` - Compiled engine or validation error.
    pub fn new(config: TraceContextBridgeConfig) -> Result<Self, TraceContextBridgeError> {
        if config.get_sample_rate_bps() > MAX_SAMPLE_RATE_BPS {
            return Err(TraceContextBridgeError::InvalidSampleRate(
                config.get_sample_rate_bps(),
            ));
        }
        if config.get_precedence().is_empty() {
            return Err(TraceContextBridgeError::EmptyPrecedence);
        }
        if config.get_max_tracestate_members() == 0 || config.get_max_tracestate_bytes() == 0 {
            return Err(TraceContextBridgeError::InvalidTracestateLimits);
        }
        let mut precedence: Vec<TraceFormat> = Vec::with_capacity(config.get_precedence().len());
        for &fmt in config.get_precedence() {
            if !precedence.contains(&fmt) {
                precedence.push(fmt);
            }
        }
        let vendor_entry: Option<(Box<str>, Box<str>)> =
            if let Some((k, v)) = config.get_tracestate_vendor_entry() {
                if !is_valid_tracestate_kv(&k, &v) {
                    return Err(TraceContextBridgeError::InvalidTracestateEntry);
                }
                let combined: String = format!("{k}={v}");
                Some((k.into_boxed_str(), combined.into_boxed_str()))
            } else {
                None
            };
        let echo_trace_id_header: Option<Box<str>> =
            if let Some(raw_hdr) = config.get_echo_trace_id_header() {
                let lowered: String = raw_hdr.trim_ascii().to_ascii_lowercase();
                if !is_valid_header_name(&lowered) {
                    return Err(TraceContextBridgeError::InvalidHeaderName(raw_hdr));
                }
                Some(lowered.into_boxed_str())
            } else {
                None
            };
        let mut excluded_exact: Vec<String> = Vec::with_capacity(config.get_excluded_paths().len());
        for raw in config.get_excluded_paths() {
            excluded_exact.push(validate_exact_path(raw)?);
        }
        excluded_exact.sort_unstable();
        excluded_exact.dedup();
        let mut excluded_exact_mask: [u64; 4] = [0u64; 4];
        let mut excluded_exact_len_mask: u64 = 0;
        let mut excluded_exact_has_root: bool = false;
        let mut excluded_exact_min_len: usize = usize::MAX;
        let mut excluded_exact_max_len: usize = 0;
        for path in excluded_exact.iter() {
            let pb: &[u8] = path.as_bytes();
            let plen: usize = pb.len();
            if plen < excluded_exact_min_len {
                excluded_exact_min_len = plen;
            }
            if plen > excluded_exact_max_len {
                excluded_exact_max_len = plen;
            }
            if plen < 64 {
                excluded_exact_len_mask |= 1u64 << plen;
            }
            if plen == 1 {
                excluded_exact_has_root = true;
            } else {
                mask256_set(&mut excluded_exact_mask, pb[1]);
            }
        }
        let has_exact_excluded: bool = !excluded_exact.is_empty();
        let (excluded_small, excluded_set): (Box<[Box<str>]>, Option<HashSetXxHash3_64<String>>) =
            if excluded_exact.len() > EXACT_SET_THRESHOLD {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for path in excluded_exact {
                    let _: bool = set.insert(path);
                }
                (Box::new([]), Some(set))
            } else {
                (
                    excluded_exact
                        .into_iter()
                        .map(String::into_boxed_str)
                        .collect::<Vec<Box<str>>>()
                        .into_boxed_slice(),
                    None,
                )
            };
        let mut excluded_prefixes: Vec<Box<str>> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        let mut excluded_prefix_mask: [u64; 4] = [0u64; 4];
        let mut excluded_prefix_has_root: bool = false;
        let mut excluded_prefix_min_len: usize = usize::MAX;
        for raw in config.get_excluded_prefixes() {
            let norm: String = normalize_prefix(raw)?;
            let pb: &[u8] = norm.as_bytes();
            let plen: usize = pb.len();
            if plen < excluded_prefix_min_len {
                excluded_prefix_min_len = plen;
            }
            if plen == 1 {
                excluded_prefix_has_root = true;
            } else {
                mask256_set(&mut excluded_prefix_mask, pb[1]);
            }
            excluded_prefixes.push(norm.into_boxed_str());
        }
        let has_exclusions: bool = has_exact_excluded || !excluded_prefixes.is_empty();
        let echo_traceparent: bool = config.get_echo_traceparent();
        let echo_source_header: bool = config.get_echo_source_header();
        let monitor_only: bool = config.get_monitor_only();
        let has_response_echo: bool = !monitor_only
            && (echo_traceparent || echo_trace_id_header.is_some() || echo_source_header);
        let emit_formats_mask: u8 = config.get_emit_formats_mask() & FORMAT_MASK_ALL;
        let sample_rate_bps: u16 = config.get_sample_rate_bps();
        let generate_root_if_missing: bool = config.get_generate_root_if_missing();
        let advance_span_id: bool = config.get_advance_span_id();
        let max_tracestate_members: usize = config.get_max_tracestate_members();
        let max_tracestate_bytes: usize = config.get_max_tracestate_bytes();
        let telemetry: Box<[TraceBridgeTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| TraceBridgeTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(TraceContextBridgeInner {
                config,
                precedence: precedence.into_boxed_slice(),
                emit_formats_mask,
                sample_rate_bps,
                generate_root_if_missing,
                advance_span_id,
                vendor_entry,
                max_tracestate_members,
                max_tracestate_bytes,
                echo_traceparent,
                echo_trace_id_header,
                echo_source_header,
                has_response_echo,
                monitor_only,
                has_exclusions,
                excluded_small,
                excluded_set,
                excluded_exact_len_mask,
                excluded_exact_mask,
                excluded_exact_has_root,
                excluded_exact_min_len,
                excluded_exact_max_len,
                excluded_prefixes: excluded_prefixes.into_boxed_slice(),
                excluded_prefix_mask,
                excluded_prefix_has_root,
                excluded_prefix_min_len,
                telemetry,
            }),
        })
    }

    /// Returns the retained source [`TraceContextBridgeConfig`].
    ///
    /// # Returns
    ///
    /// - `&TraceContextBridgeConfig` - Source configuration.
    #[inline(always)]
    pub fn get_config(&self) -> &TraceContextBridgeConfig {
        let Self { inner } = self;
        &inner.config
    }

    /// Reports whether `path` is excluded from trace context bridging using 256-bit and 64-bit prefilter masks.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when excluded.
    #[inline]
    pub fn is_path_excluded(&self, path: &str) -> bool {
        let Self { inner } = self;
        if !inner.has_exclusions {
            return false;
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if inner.excluded_prefix_has_root && pb.first() == Some(&b'/') {
            return true;
        }
        if plen < 2 {
            return inner.excluded_exact_has_root && plen == 1 && pb[0] == b'/';
        }
        let b1: u8 = pb[1];
        if plen >= inner.excluded_exact_min_len
            && plen <= inner.excluded_exact_max_len
            && (plen >= 64 || (inner.excluded_exact_len_mask & (1u64 << plen)) != 0)
            && mask256_has(&inner.excluded_exact_mask, b1)
        {
            if let Some(ref set) = inner.excluded_set {
                if set.contains(path) {
                    return true;
                }
            } else {
                let last: u8 = pb[plen - 1];
                if inner.excluded_small.iter().map(Box::as_ref).any(|p: &str| {
                    let eb: &[u8] = p.as_bytes();
                    eb.len() == plen && eb[plen - 1] == last && eb == pb
                }) {
                    return true;
                }
            }
        }
        !inner.excluded_prefixes.is_empty()
            && plen >= inner.excluded_prefix_min_len
            && mask256_has(&inner.excluded_prefix_mask, b1)
            && inner
                .excluded_prefixes
                .iter()
                .map(Box::as_ref)
                .any(|prefix: &str| segment_prefix_matches(path, prefix))
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 cache-line-aligned stripes.
    ///
    /// # Returns
    ///
    /// - `TraceContextBridgeMetricsSnapshot` - Aggregated telemetry counters.
    pub fn metrics(&self) -> TraceContextBridgeMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: TraceContextBridgeMetricsSnapshot =
            TraceContextBridgeMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.requests_total += stripe.requests_total.load(Ordering::Relaxed);
            snap.bypassed += stripe.bypassed.load(Ordering::Relaxed);
            snap.extracted_w3c += stripe.extracted_w3c.load(Ordering::Relaxed);
            snap.extracted_b3_single += stripe.extracted_b3_single.load(Ordering::Relaxed);
            snap.extracted_b3_multi += stripe.extracted_b3_multi.load(Ordering::Relaxed);
            snap.extracted_aws_xray += stripe.extracted_aws_xray.load(Ordering::Relaxed);
            snap.extracted_gcp += stripe.extracted_gcp.load(Ordering::Relaxed);
            snap.extracted_datadog += stripe.extracted_datadog.load(Ordering::Relaxed);
            snap.generated_root += stripe.generated_root.load(Ordering::Relaxed);
            snap.malformed_headers += stripe.malformed_headers.load(Ordering::Relaxed);
            snap.sampled_in += stripe.sampled_in.load(Ordering::Relaxed);
            snap.sampled_out += stripe.sampled_out.load(Ordering::Relaxed);
            snap.response_echoed += stripe.response_echoed.load(Ordering::Relaxed);
        }
        snap
    }

    /// Extracts one candidate inbound trace format from `headers`.
    ///
    /// # Arguments
    ///
    /// - `&RequestHeaders` - Incoming HTTP request headers.
    /// - `TraceFormat` - Wire protocol format to inspect.
    ///
    /// # Returns
    ///
    /// - `FormatParseResult` - `Absent`, `Parsed`, or `Malformed`.
    #[inline]
    fn probe_format(headers: &RequestHeaders, format: TraceFormat) -> FormatParseResult {
        match format {
            TraceFormat::W3c => match find_req_header_back(headers, HEADER_TRACEPARENT) {
                None => FormatParseResult::Absent,
                Some(val) => match parse_w3c_traceparent(val) {
                    Some(parsed) => FormatParseResult::Parsed(parsed),
                    None => FormatParseResult::Malformed,
                },
            },
            TraceFormat::B3Single => match find_req_header_back(headers, HEADER_B3) {
                None => FormatParseResult::Absent,
                Some(val) => match parse_b3_single(val) {
                    Some(parsed) => FormatParseResult::Parsed(parsed),
                    None => FormatParseResult::Malformed,
                },
            },
            TraceFormat::B3Multi => parse_b3_multi(headers),
            TraceFormat::AwsXRay => match find_req_header_back(headers, HEADER_AWS_XRAY) {
                None => FormatParseResult::Absent,
                Some(val) => match parse_aws_xray(val) {
                    Some(parsed) => FormatParseResult::Parsed(parsed),
                    None => FormatParseResult::Malformed,
                },
            },
            TraceFormat::GcpCloudTrace => match find_req_header_back(headers, HEADER_GCP_TRACE) {
                None => FormatParseResult::Absent,
                Some(val) => match parse_gcp_cloud_trace(val) {
                    Some(parsed) => FormatParseResult::Parsed(parsed),
                    None => FormatParseResult::Malformed,
                },
            },
            TraceFormat::Datadog => parse_datadog(headers),
        }
    }

    /// Processes an incoming request: extracts or mints trace context, applies sampling, translates configured outbound headers, attaches summary, and records telemetry.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<TraceContextSummary>` - Resolved summary, or `None` when path was excluded.
    #[inline]
    pub fn process_request(&self, ctx: &mut Context) -> Option<TraceContextSummary> {
        let Self { inner } = self;
        let stripe_idx: usize = current_telemetry_stripe();
        let stripe: &TraceBridgeTelemetryStripe = &inner.telemetry[stripe_idx];
        if self.is_path_excluded(ctx.get_request().get_path()) {
            let _: u64 = stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let _: u64 = stripe.requests_total.fetch_add(1, Ordering::Relaxed);
        let req_headers: &RequestHeaders = ctx.get_request().get_headers();
        let mut extracted: Option<(TraceFormat, ParsedWireTrace)> = None;
        let mut malformed_count: u8 = 0;
        for &fmt in inner.precedence.iter() {
            match Self::probe_format(req_headers, fmt) {
                FormatParseResult::Absent => {}
                FormatParseResult::Malformed => {
                    malformed_count = malformed_count.saturating_add(1);
                }
                FormatParseResult::Parsed(wire) => {
                    extracted = Some((fmt, wire));
                    break;
                }
            }
        }
        if malformed_count > 0 {
            let _: u64 = stripe
                .malformed_headers
                .fetch_add(u64::from(malformed_count), Ordering::Relaxed);
        }
        let existing_tracestate: Option<&str> =
            find_req_header_back(req_headers, HEADER_TRACESTATE);
        let merged_tracestate: Option<String> = merge_and_clamp_tracestate(
            existing_tracestate,
            inner.vendor_entry.as_ref(),
            inner.max_tracestate_members,
            inner.max_tracestate_bytes,
        );
        let summary: TraceContextSummary = if let Some((fmt, wire)) = extracted {
            match fmt {
                TraceFormat::W3c => {
                    let _: u64 = stripe.extracted_w3c.fetch_add(1, Ordering::Relaxed);
                }
                TraceFormat::B3Single => {
                    let _: u64 = stripe.extracted_b3_single.fetch_add(1, Ordering::Relaxed);
                }
                TraceFormat::B3Multi => {
                    let _: u64 = stripe.extracted_b3_multi.fetch_add(1, Ordering::Relaxed);
                }
                TraceFormat::AwsXRay => {
                    let _: u64 = stripe.extracted_aws_xray.fetch_add(1, Ordering::Relaxed);
                }
                TraceFormat::GcpCloudTrace => {
                    let _: u64 = stripe.extracted_gcp.fetch_add(1, Ordering::Relaxed);
                }
                TraceFormat::Datadog => {
                    let _: u64 = stripe.extracted_datadog.fetch_add(1, Ordering::Relaxed);
                }
            }
            let (span_id, parent_span_id): (SpanId, Option<SpanId>) = if wire.span_id == 0 {
                (generate_span_id(), None)
            } else if inner.advance_span_id {
                (generate_span_id(), Some(wire.span_id))
            } else {
                (wire.span_id, Some(wire.span_id))
            };
            let sampled: bool = wire
                .sampled
                .unwrap_or_else(|| sample_deterministic_bps(wire.trace_id, inner.sample_rate_bps));
            let trace_flags: u8 = (wire.flags & !0x01) | u8::from(sampled);
            let tp_buf: [u8; W3C_TRACEPARENT_LEN] =
                format_w3c_traceparent_stack(wire.trace_id, span_id, trace_flags);
            let tp_str: &str = unsafe { from_utf8_unchecked(&tp_buf) };
            TraceContextSummary {
                trace_id: wire.trace_id,
                span_id,
                parent_span_id,
                sampled,
                trace_flags,
                origin: TraceOrigin::Extracted(fmt),
                malformed_count,
                traceparent: tp_str.to_owned(),
                trace_id_hex: tp_str[3..35].to_owned(),
                tracestate: merged_tracestate,
            }
        } else if inner.generate_root_if_missing {
            let _: u64 = stripe.generated_root.fetch_add(1, Ordering::Relaxed);
            let trace_id: TraceId = generate_trace_id();
            let span_id: SpanId = generate_span_id();
            let sampled: bool = sample_deterministic_bps(trace_id, inner.sample_rate_bps);
            let trace_flags: u8 = u8::from(sampled);
            let tp_buf: [u8; W3C_TRACEPARENT_LEN] =
                format_w3c_traceparent_stack(trace_id, span_id, trace_flags);
            let tp_str: &str = unsafe { from_utf8_unchecked(&tp_buf) };
            TraceContextSummary {
                trace_id,
                span_id,
                parent_span_id: None,
                sampled,
                trace_flags,
                origin: TraceOrigin::Generated,
                malformed_count,
                traceparent: tp_str.to_owned(),
                trace_id_hex: tp_str[3..35].to_owned(),
                tracestate: merged_tracestate,
            }
        } else {
            let empty_summary: TraceContextSummary = TraceContextSummary {
                trace_id: 0,
                span_id: 0,
                parent_span_id: None,
                sampled: false,
                trace_flags: 0,
                origin: TraceOrigin::None,
                malformed_count,
                traceparent: String::new(),
                trace_id_hex: String::new(),
                tracestate: merged_tracestate,
            };
            put_trace_summary(ctx, empty_summary.clone());
            return Some(empty_summary);
        };
        if summary.get_sampled() {
            let _: u64 = stripe.sampled_in.fetch_add(1, Ordering::Relaxed);
        } else {
            let _: u64 = stripe.sampled_out.fetch_add(1, Ordering::Relaxed);
        }
        if !inner.monitor_only {
            self.inject_outbound_headers(ctx.get_mut_request().get_mut_headers(), &summary);
        }
        put_trace_summary(ctx, summary.clone());
        Some(summary)
    }

    /// Injects all configured outbound tracing wire headers into `headers` using stack-allocated formatters.
    ///
    /// # Arguments
    ///
    /// - `&mut RequestHeaders` - Target request headers map.
    /// - `&TraceContextSummary` - Resolved non-empty trace summary.
    #[inline]
    fn inject_outbound_headers(&self, headers: &mut RequestHeaders, summary: &TraceContextSummary) {
        let Self { inner } = self;
        let mask: u8 = inner.emit_formats_mask;
        let trace_id: TraceId = summary.get_trace_id();
        let span_id: SpanId = summary.get_span_id();
        let sampled: bool = summary.get_sampled();
        if (mask & FORMAT_MASK_W3C) != 0 {
            set_req_header_reuse(headers, HEADER_TRACEPARENT, summary.get_traceparent());
            if let Some(ref ts) = summary.tracestate {
                set_req_header_reuse(headers, HEADER_TRACESTATE, ts);
            }
        }
        if (mask & FORMAT_MASK_B3_SINGLE) != 0 {
            let (buf, len): ([u8; GCP_STACK_CAP], usize) =
                format_b3_single_stack(trace_id, span_id, sampled);
            let val: &str = unsafe { from_utf8_unchecked(&buf[..len]) };
            set_req_header_reuse(headers, HEADER_B3, val);
        }
        if (mask & FORMAT_MASK_B3_MULTI) != 0 {
            let tp: &str = summary.get_traceparent();
            set_req_header_reuse(headers, HEADER_B3_TRACE_ID, &tp[3..35]);
            set_req_header_reuse(headers, HEADER_B3_SPAN_ID, &tp[36..52]);
            set_req_header_reuse(
                headers,
                HEADER_B3_SAMPLED,
                if sampled { STR_ONE } else { STR_ZERO },
            );
        }
        if (mask & FORMAT_MASK_AWS_XRAY) != 0 {
            let (buf, len): ([u8; AWS_XRAY_STACK_CAP], usize) =
                format_aws_xray_stack(trace_id, span_id, sampled);
            let val: &str = unsafe { from_utf8_unchecked(&buf[..len]) };
            set_req_header_reuse(headers, HEADER_AWS_XRAY, val);
        }
        if (mask & FORMAT_MASK_GCP) != 0 {
            let (buf, len): ([u8; GCP_STACK_CAP], usize) =
                format_gcp_stack(trace_id, span_id, sampled);
            let val: &str = unsafe { from_utf8_unchecked(&buf[..len]) };
            set_req_header_reuse(headers, HEADER_GCP_TRACE, val);
        }
        if (mask & FORMAT_MASK_DATADOG) != 0 {
            let mut tid_buf: [MaybeUninit<u8>; U64_DEC_STACK_CAP] =
                [const { MaybeUninit::uninit() }; U64_DEC_STACK_CAP];
            let tid_start: usize = format_u64_dec_into(trace_id as u64, &mut tid_buf);
            let tid_str: &str = unsafe {
                from_utf8_unchecked(from_raw_parts(
                    tid_buf.as_ptr().add(tid_start).cast::<u8>(),
                    U64_DEC_STACK_CAP - tid_start,
                ))
            };
            let mut pid_buf: [MaybeUninit<u8>; U64_DEC_STACK_CAP] =
                [const { MaybeUninit::uninit() }; U64_DEC_STACK_CAP];
            let pid_start: usize = format_u64_dec_into(span_id, &mut pid_buf);
            let pid_str: &str = unsafe {
                from_utf8_unchecked(from_raw_parts(
                    pid_buf.as_ptr().add(pid_start).cast::<u8>(),
                    U64_DEC_STACK_CAP - pid_start,
                ))
            };
            set_req_header_reuse(headers, HEADER_DATADOG_TRACE_ID, tid_str);
            set_req_header_reuse(headers, HEADER_DATADOG_PARENT_ID, pid_str);
            set_req_header_reuse(
                headers,
                HEADER_DATADOG_SAMPLING_PRIORITY,
                if sampled { STR_ONE } else { STR_ZERO },
            );
        }
    }

    /// Echoes configured bidirectional trace headers (`traceparent`, `x-trace-id`, `x-trace-bridge-source`) onto the HTTP response.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when at least one response header was stamped.
    #[inline]
    pub fn process_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        if !inner.has_response_echo {
            return false;
        }
        let (traceparent, trace_id_hex, origin_str): (String, String, &'static str) = {
            let Some(summary) = get_trace_summary_ref(ctx) else {
                return false;
            };
            if summary.get_origin() == TraceOrigin::None {
                return false;
            }
            (
                summary.get_traceparent().clone(),
                summary.get_trace_id_hex().clone(),
                summary.get_origin().as_str(),
            )
        };
        let resp_headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
        if inner.echo_traceparent {
            set_resp_header_reuse(resp_headers, HEADER_TRACEPARENT, &traceparent);
        }
        if let Some(ref hdr) = inner.echo_trace_id_header {
            set_resp_header_reuse(resp_headers, hdr, &trace_id_hex);
        }
        if inner.echo_source_header {
            set_resp_header_reuse(resp_headers, HEADER_TRACE_BRIDGE_SOURCE, origin_str);
        }
        let stripe_idx: usize = current_telemetry_stripe();
        let _: u64 = inner.telemetry[stripe_idx]
            .response_echoed
            .fetch_add(1, Ordering::Relaxed);
        true
    }
}

/// Process-wide lifecycle controller for [`TraceContextBridgePlugin`].
impl TraceContextBridgePlugin {
    /// Initializes the global [`TraceContextBridgeEngine`] installed into [`TraceContextBridgeRequestHook`] and [`TraceContextBridgeResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `TraceContextBridgeConfig` - Bridge configuration.
    ///
    /// # Returns
    ///
    /// - `Result<TraceContextBridgeEngine, TraceContextBridgeError>` - Installed engine handle or validation/already-initialized error.
    pub fn init(
        config: TraceContextBridgeConfig,
    ) -> Result<TraceContextBridgeEngine, TraceContextBridgeError> {
        let engine: TraceContextBridgeEngine = TraceContextBridgeEngine::new(config)?;
        TRACE_CONTEXT_BRIDGE_ENGINE
            .set(engine.clone())
            .map_err(|_: TraceContextBridgeEngine| TraceContextBridgeError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Reports whether the global [`TraceContextBridgeEngine`] has been initialized.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` after [`TraceContextBridgePlugin::init`] succeeds.
    #[inline(always)]
    pub fn is_initialized() -> bool {
        TRACE_CONTEXT_BRIDGE_ENGINE.get().is_some()
    }

    /// Returns a cloned handle to the globally installed [`TraceContextBridgeEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<TraceContextBridgeEngine>` - Installed engine handle, or `None`.
    #[inline(always)]
    pub fn engine() -> Option<TraceContextBridgeEngine> {
        TRACE_CONTEXT_BRIDGE_ENGINE.get().cloned()
    }

    /// Returns the aggregated telemetry snapshot of the globally installed engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<TraceContextBridgeMetricsSnapshot>` - Telemetry snapshot, or `None`.
    pub fn metrics() -> Option<TraceContextBridgeMetricsSnapshot> {
        TRACE_CONTEXT_BRIDGE_ENGINE
            .get()
            .map(TraceContextBridgeEngine::metrics)
    }

    /// Extracts the [`TraceContextSummary`] attached to `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<TraceContextSummary>` - Attached summary, or `None`.
    #[inline]
    pub fn get_summary(ctx: &Context) -> Option<TraceContextSummary> {
        TraceContextSummary::from_context(ctx)
    }
}

/// Implements [`ServerHook`] for [`TraceContextBridgeRequestHook`] (`#[request_middleware(-178)]`).
impl ServerHook for TraceContextBridgeRequestHook {
    /// Constructs a per-request [`TraceContextBridgeRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Translates inbound tracing context synchronously without constructing an async future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = TRACE_CONTEXT_BRIDGE_ENGINE.get() {
            let _: Option<TraceContextSummary> = engine.process_request(ctx);
        }
        Some(Status::Continue)
    }

    /// Delegates async request execution directly to the zero-future synchronous path.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}

/// Implements [`ServerHook`] for [`TraceContextBridgeResponseHook`] (`#[response_middleware(-86)]`).
impl ServerHook for TraceContextBridgeResponseHook {
    /// Constructs a per-response [`TraceContextBridgeResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Echoes canonical trace headers onto the HTTP response synchronously without constructing an async future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = TRACE_CONTEXT_BRIDGE_ENGINE.get() {
            let _: bool = engine.process_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Delegates async response execution directly to the zero-future synchronous path.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
