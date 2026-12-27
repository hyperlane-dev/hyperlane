use super::*;

/// Human-readable error formatting for [`B3PropagationError`].
impl Display for B3PropagationError {
    /// Formats a [`B3PropagationError`] variant into `f`.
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
            Self::InvalidSamplingBps(bps) => {
                write!(f, "{ERR_INVALID_SAMPLING_BPS_PREFIX}{bps}")
            }
            Self::InvalidPath(path) => write!(f, "{ERR_INVALID_PATH_PREFIX}{path}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Standard `Error` marker implementation for [`B3PropagationError`].
impl Error for B3PropagationError {}

/// Parsing, formatting, W3C bridging, and child-span helpers for [`B3Context`].
impl B3Context {
    /// Parses a full Zipkin B3 single header (`{TraceId}-{SpanId}[-{Sampled}[-{ParentSpanId}]]`).
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `b3` header value.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Parsed [`B3Context`], or `None` when malformed.
    #[inline]
    pub fn parse_single(raw: &str) -> Option<Self> {
        let parsed: ParsedB3Fields = parse_b3_single_full(raw, false)?;
        Some(Self::from_parsed(parsed))
    }

    /// Parses Zipkin B3 multi-header fields (`X-B3-TraceId`, `X-B3-SpanId`, optional `X-B3-ParentSpanId`, `X-B3-Sampled`, `X-B3-Flags`).
    ///
    /// # Arguments
    ///
    /// - `Option<&str>` - Optional `X-B3-TraceId` header value.
    /// - `Option<&str>` - Optional `X-B3-SpanId` header value.
    /// - `Option<&str>` - Optional `X-B3-ParentSpanId` header value.
    /// - `Option<&str>` - Optional `X-B3-Sampled` header value.
    /// - `Option<&str>` - Optional `X-B3-Flags` header value.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Parsed [`B3Context`], or `None` when incomplete or malformed.
    #[inline]
    pub fn parse_multi(
        trace_id: Option<&str>,
        span_id: Option<&str>,
        parent_span_id: Option<&str>,
        sampled: Option<&str>,
        flags: Option<&str>,
    ) -> Option<Self> {
        let parsed: ParsedB3Fields =
            parse_b3_multi_fields(trace_id, span_id, parent_span_id, sampled, flags, false)?;
        Some(Self::from_parsed(parsed))
    }

    /// Parses a W3C Trace Context `traceparent` header into a bridged [`B3Context`].
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw W3C `traceparent` header value.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Bridged [`B3Context`] with [`B3Origin::W3cBridge`], or `None` when malformed.
    #[inline]
    pub fn parse_w3c_traceparent(raw: &str) -> Option<Self> {
        let parsed: ParsedB3Fields = parse_w3c_traceparent_fields(raw)?;
        Some(Self::from_parsed(parsed))
    }

    /// Materializes a [`B3Context`] from validated stack [`ParsedB3Fields`].
    ///
    /// # Arguments
    ///
    /// - `ParsedB3Fields` - Validated stack-allocated B3 fields.
    ///
    /// # Returns
    ///
    /// - `Self` - Owned [`B3Context`].
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn from_parsed(parsed: ParsedB3Fields) -> Self {
        let trace_str: &str = unsafe { from_utf8_unchecked(&parsed.trace_buf[..parsed.trace_len]) };
        let span_str: &str = unsafe { from_utf8_unchecked(&parsed.span_buf) };
        let parent_span_id: Option<String> = parsed
            .parent_buf
            .as_ref()
            .map(|p: &[u8; 16]| unsafe { from_utf8_unchecked(p) }.to_owned());
        Self {
            trace_id: trace_str.to_owned(),
            span_id: span_str.to_owned(),
            parent_span_id,
            sample_state: parsed.sample_state,
            origin: parsed.origin,
        }
    }

    /// Reports whether this trace context is sampled (`Accept` or `Debug`).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when sampled.
    #[inline]
    pub fn is_sampled(&self) -> bool {
        matches!(
            self.get_sample_state(),
            B3SampleState::Accept | B3SampleState::Debug
        )
    }

    /// Reports whether this trace context has debug sampling enabled (`B3SampleState::Debug`).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when in debug mode.
    #[inline]
    pub fn is_debug(&self) -> bool {
        self.get_sample_state() == B3SampleState::Debug
    }

    /// Reports whether the trace identifier is 128-bit (32 hex chars).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` for 128-bit trace IDs, `false` for 64-bit trace IDs.
    #[inline]
    pub fn is_128bit(&self) -> bool {
        self.get_trace_id().len() == B3_TRACE_ID_128_LEN
    }

    /// Returns a 128-bit (32-char) trace identifier, left-padding 64-bit IDs with 16 `'0'` characters.
    ///
    /// # Returns
    ///
    /// - `String` - 32-character lowercase hexadecimal trace identifier.
    #[inline]
    pub fn padded_trace_id_128(&self) -> String {
        let tid: &str = self.get_trace_id().as_str();
        if tid.len() == B3_TRACE_ID_64_LEN {
            let mut out: String = String::with_capacity(B3_TRACE_ID_128_LEN);
            let pad: &str = unsafe { from_utf8_unchecked(B3_ZERO_PAD_16) };
            out.push_str(pad);
            out.push_str(tid);
            out
        } else {
            tid.to_owned()
        }
    }

    /// Formats this context as a compact Zipkin B3 single-header string (`b3`) using a 96-byte stack buffer.
    ///
    /// # Returns
    ///
    /// - `String` - Canonical B3 single-header value.
    #[inline]
    pub fn format_b3_single(&self) -> String {
        let Self {
            trace_id,
            span_id,
            parent_span_id,
            sample_state,
            ..
        } = self;
        let mut buf: [MaybeUninit<u8>; B3_SINGLE_STACK_CAP] =
            [const { MaybeUninit::uninit() }; B3_SINGLE_STACK_CAP];
        let parent_bytes: Option<&[u8]> = parent_span_id.as_deref().map(str::as_bytes);
        format_b3_single_stack(
            trace_id.as_bytes(),
            span_id.as_bytes(),
            *sample_state,
            parent_bytes,
            &mut buf,
        )
        .to_owned()
    }

    /// Formats this context as a canonical 55-byte W3C Trace Context `traceparent` string.
    ///
    /// # Returns
    ///
    /// - `String` - Canonical `00-<32hex>-<16hex>-<00|01>` header value.
    #[inline]
    pub fn format_w3c_traceparent(&self) -> String {
        let Self {
            trace_id, span_id, ..
        } = self;
        let mut buf: [MaybeUninit<u8>; B3_SINGLE_STACK_CAP] =
            [const { MaybeUninit::uninit() }; B3_SINGLE_STACK_CAP];
        format_w3c_traceparent_stack(
            trace_id.as_bytes(),
            span_id.as_bytes(),
            self.is_sampled(),
            &mut buf,
        )
        .to_owned()
    }

    /// Creates a child [`B3Context`] with a freshly generated 64-bit `span_id` and `parent_span_id = Some(self.span_id)`.
    ///
    /// # Returns
    ///
    /// - `Self` - Derived child span context preserving trace ID, sampling state, and origin.
    #[inline]
    pub fn child_span(&self) -> Self {
        let child_bytes: [u8; 16] = encode_hex_u64(next_nonzero_u64());
        let child_str: &str = unsafe { from_utf8_unchecked(&child_bytes) };
        Self {
            trace_id: self.get_trace_id().clone(),
            span_id: child_str.to_owned(),
            parent_span_id: Some(self.get_span_id().clone()),
            sample_state: self.get_sample_state(),
            origin: self.get_origin(),
        }
    }
}

/// Default Zipkin B3 propagation configuration (`Single` format, 128-bit trace IDs, 100% deterministic sampling, `FallbackNew`).
impl Default for B3PropagationConfig {
    /// Returns a production-ready default [`B3PropagationConfig`].
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            emit_format: B3HeaderFormat::Single,
            emit_response_headers: true,
            pad_64bit_to_128bit: false,
            generate_128bit_trace_id: true,
            invalid_policy: B3InvalidPolicy::FallbackNew,
            sampling_bps: B3_MAX_SAMPLING_BPS,
            deterministic_sampling: true,
            honor_debug_flag: true,
            w3c_traceparent_bridge: false,
            create_child_span: false,
            exempt_paths: Vec::new(),
            exempt_prefixes: Vec::new(),
            reject_body: DEFAULT_B3_REJECT_BODY.to_owned(),
        }
    }
}

/// Fluent builder methods for [`B3PropagationConfig`].
impl B3PropagationConfig {
    /// Sets the outbound Zipkin B3 wire header format (`Single`, `Multi`, or `Both`).
    ///
    /// # Arguments
    ///
    /// - `B3HeaderFormat` - Outbound header format.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_format(mut self, format: B3HeaderFormat) -> Self {
        self.set_emit_format(format);
        self
    }

    /// Enables or disables outbound B3 response header emission.
    ///
    /// # Arguments
    ///
    /// - `bool` - Emit response headers when `true`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_response_headers(mut self, enabled: bool) -> Self {
        self.set_emit_response_headers(enabled);
        self
    }

    /// Enables or disables left-padding incoming 64-bit trace IDs to 128-bit.
    ///
    /// # Arguments
    ///
    /// - `bool` - Zero-pad 64-bit trace IDs to 128-bit when `true`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_pad_64bit_to_128bit(mut self, enabled: bool) -> Self {
        self.set_pad_64bit_to_128bit(enabled);
        self
    }

    /// Configures whether newly originated trace IDs are 128-bit (`true`) or 64-bit (`false`).
    ///
    /// # Arguments
    ///
    /// - `bool` - Generate 128-bit trace IDs when `true`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_generate_128bit_trace_id(mut self, enabled: bool) -> Self {
        self.set_generate_128bit_trace_id(enabled);
        self
    }

    /// Sets the invalid B3 header policy (`FallbackNew` or `Enforce`).
    ///
    /// # Arguments
    ///
    /// - `B3InvalidPolicy` - Policy applied on malformed incoming B3 headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_invalid_policy(mut self, policy: B3InvalidPolicy) -> Self {
        self.set_invalid_policy(policy);
        self
    }

    /// Sets the sampling rate in basis points (`0..=10_000`).
    ///
    /// # Arguments
    ///
    /// - `u16` - Sampling probability in basis points.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_sampling_bps(mut self, bps: u16) -> Self {
        self.set_sampling_bps(bps);
        self
    }

    /// Configures deterministic trace-ID hashing (`true`) vs thread-local `SplitMix64` (`false`) sampling.
    ///
    /// # Arguments
    ///
    /// - `bool` - Deterministic sampling toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_deterministic_sampling(mut self, enabled: bool) -> Self {
        self.set_deterministic_sampling(enabled);
        self
    }

    /// Configures whether incoming B3 debug flags (`d` / `X-B3-Flags: 1`) are preserved or downgraded to `Accept`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Preserve debug sampling flag when `true`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_honor_debug_flag(mut self, enabled: bool) -> Self {
        self.set_honor_debug_flag(enabled);
        self
    }

    /// Enables or disables bidirectional W3C `traceparent` <-> B3 bridging.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable W3C `traceparent` bridge when `true`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_w3c_traceparent_bridge(mut self, enabled: bool) -> Self {
        self.set_w3c_traceparent_bridge(enabled);
        self
    }

    /// Configures whether valid inbound B3 contexts automatically spawn a child span on request entry.
    ///
    /// # Arguments
    ///
    /// - `bool` - Mint a child span when `true`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_create_child_span(mut self, enabled: bool) -> Self {
        self.set_create_child_span(enabled);
        self
    }

    /// Appends exact request paths exempted from B3 extraction and emission.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of exact path strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.get_mut_exempt_paths()
            .extend(paths.into_iter().map(Into::into));
        self
    }

    /// Appends segment-bounded path prefixes exempted from B3 extraction and emission.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of path prefix strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.get_mut_exempt_prefixes()
            .extend(prefixes.into_iter().map(Into::into));
        self
    }

    /// Sets a custom plain-text body returned for `400 Bad Request` enforce-mode rejections.
    ///
    /// # Arguments
    ///
    /// - `S` - Custom rejection response body.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_body<S>(mut self, body: S) -> Self
    where
        S: Into<String>,
    {
        self.set_reject_body(body.into());
        self
    }
}

/// Compiled zero-allocation Zipkin B3 propagation engine methods.
impl B3PropagationEngine {
    /// Validates and compiles a [`B3PropagationConfig`] into an immutable thread-safe [`B3PropagationEngine`].
    ///
    /// # Arguments
    ///
    /// - `B3PropagationConfig` - Declarative B3 propagation configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, B3PropagationError>` - Compiled engine or configuration validation error.
    pub fn compile(config: B3PropagationConfig) -> Result<Self, B3PropagationError> {
        let B3PropagationConfig {
            emit_format,
            emit_response_headers,
            pad_64bit_to_128bit,
            generate_128bit_trace_id,
            invalid_policy,
            sampling_bps,
            deterministic_sampling,
            honor_debug_flag,
            w3c_traceparent_bridge,
            create_child_span,
            exempt_paths,
            exempt_prefixes,
            reject_body,
        } = config;
        if sampling_bps > B3_MAX_SAMPLING_BPS {
            return Err(B3PropagationError::InvalidSamplingBps(sampling_bps));
        }
        let mut normalized_paths: Vec<String> = Vec::with_capacity(exempt_paths.len());
        for raw in exempt_paths {
            normalized_paths.push(normalize_route_path(&raw)?);
        }
        let mut exempt_exact_min_len: usize = usize::MAX;
        let mut exempt_exact_max_len: usize = 0;
        let mut exempt_exact_has_root: bool = false;
        for path in &normalized_paths {
            let pb: &[u8] = path.as_bytes();
            if pb.len() <= 1 {
                exempt_exact_has_root = true;
            } else {
                if pb.len() < exempt_exact_min_len {
                    exempt_exact_min_len = pb.len();
                }
                if pb.len() > exempt_exact_max_len {
                    exempt_exact_max_len = pb.len();
                }
            }
        }
        let mut exempt_exact_mask: [u64; 4] = [0u64; 4];
        let mut exempt_exact_len_mask: u64 = 0;
        for path in &normalized_paths {
            let pb: &[u8] = path.as_bytes();
            if pb.len() < 64 {
                exempt_exact_len_mask |= 1u64 << pb.len();
            }
            if pb.len() > 1 {
                let b: usize = path_filter_bit(pb, exempt_exact_min_len);
                exempt_exact_mask[b >> 6] |= 1u64 << (b & 63);
            }
        }
        let (exempt_small, exempt_set): (Box<[String]>, Option<HashSetXxHash3_64<String>>) =
            if normalized_paths.len() > EXACT_SET_THRESHOLD {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for path in normalized_paths {
                    let _: bool = set.insert(path);
                }
                (Box::new([]), Some(set))
            } else {
                (normalized_paths.into_boxed_slice(), None)
            };
        let mut normalized_prefixes: Vec<String> = Vec::with_capacity(exempt_prefixes.len());
        for raw in exempt_prefixes {
            normalized_prefixes.push(normalize_route_path(&raw)?);
        }
        let mut exempt_prefix_min_len: usize = usize::MAX;
        let mut exempt_prefix_has_root: bool = false;
        for prefix in &normalized_prefixes {
            let bytes: &[u8] = prefix.as_bytes();
            if bytes.len() <= 1 {
                exempt_prefix_has_root = true;
                continue;
            }
            if bytes.len() < exempt_prefix_min_len {
                exempt_prefix_min_len = bytes.len();
            }
        }
        let mut exempt_prefix_mask: [u64; 4] = [0u64; 4];
        for prefix in &normalized_prefixes {
            let bytes: &[u8] = prefix.as_bytes();
            if bytes.len() > 1 {
                let b: usize = path_filter_bit(bytes, exempt_prefix_min_len);
                exempt_prefix_mask[b >> 6] |= 1u64 << (b & 63);
            }
        }
        let has_exemptions: bool =
            !exempt_small.is_empty() || exempt_set.is_some() || !normalized_prefixes.is_empty();
        let (reject_wire, reject_head_wire): (Arc<[u8]>, Arc<[u8]>) =
            build_reject_wires(&reject_body);
        let telemetry: Box<[B3TelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| B3TelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(B3PropagationEngineInner {
                emit_format,
                emit_response_headers,
                pad_64bit_to_128bit,
                generate_128bit_trace_id,
                invalid_policy,
                sampling_bps,
                deterministic_sampling,
                honor_debug_flag,
                w3c_traceparent_bridge,
                create_child_span,
                exempt_small,
                exempt_set,
                exempt_exact_len_mask,
                exempt_exact_mask,
                exempt_exact_min_len,
                exempt_exact_max_len,
                exempt_exact_has_root,
                exempt_prefixes: normalized_prefixes.into_boxed_slice(),
                exempt_prefix_mask,
                exempt_prefix_min_len,
                exempt_prefix_has_root,
                has_exemptions,
                reject_body,
                reject_wire,
                reject_head_wire,
                telemetry,
            }),
        })
    }

    /// Returns the frozen pre-serialized HTTP/1.1 `400 Bad Request` wire frame for enforce-mode rejections.
    ///
    /// # Returns
    ///
    /// - `&[u8]` - Frozen HTTP/1.1 wire response bytes.
    #[inline]
    pub fn reject_wire(&self) -> &[u8] {
        let Self { inner } = self;
        &inner.reject_wire
    }

    /// Returns the configured plain-text rejection body used for HTTP/2 and HTTP/3 fallback responses.
    ///
    /// # Returns
    ///
    /// - `&str` - Plain-text rejection body.
    #[inline]
    pub fn reject_body(&self) -> &str {
        let Self { inner } = self;
        &inner.reject_body
    }

    /// Reports whether `path` matches an exact exempt path or exempt prefix.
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
        let Self { inner } = self;
        if !inner.has_exemptions {
            return false;
        }
        let bytes: &[u8] = path.as_bytes();
        let len: usize = bytes.len();
        if !inner.exempt_small.is_empty() || inner.exempt_set.is_some() {
            let exact_possible: bool = if len <= 1 {
                inner.exempt_exact_has_root
            } else if len < inner.exempt_exact_min_len
                || len > inner.exempt_exact_max_len
                || (len < 64 && ((inner.exempt_exact_len_mask >> len) & 1) == 0)
            {
                false
            } else {
                let b: usize = path_filter_bit(bytes, inner.exempt_exact_min_len);
                (inner.exempt_exact_mask[b >> 6] & (1u64 << (b & 63))) != 0
            };
            if exact_possible {
                if let Some(ref set) = inner.exempt_set {
                    if set.contains(path) {
                        return true;
                    }
                } else {
                    for exact in inner.exempt_small.iter() {
                        if exact.as_str() == path {
                            return true;
                        }
                    }
                }
            }
        }
        if inner.exempt_prefixes.is_empty() {
            return false;
        }
        if !inner.exempt_prefix_has_root {
            if len < inner.exempt_prefix_min_len {
                return false;
            }
            let b: usize = path_filter_bit(bytes, inner.exempt_prefix_min_len);
            if (inner.exempt_prefix_mask[b >> 6] & (1u64 << (b & 63))) == 0 {
                return false;
            }
        }
        inner
            .exempt_prefixes
            .iter()
            .any(|prefix: &String| path_matches_prefix(path, prefix))
    }

    /// Extracts or originates a Zipkin B3 trace context for `ctx`, storing it in place with keep-alive slot reuse.
    ///
    /// Returns `false` only when [`B3InvalidPolicy::Enforce`] rejects a malformed incoming B3 header.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when request processing should continue; `false` when rejected under `Enforce`.
    pub fn apply_request(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        if self.is_path_exempt(ctx.get_request().get_path()) {
            return true;
        }
        let stripe: &B3TelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        let extracted: ExtractedB3Headers<'_> = extract_b3_headers(
            ctx.get_request().get_headers(),
            inner.w3c_traceparent_bridge,
        );
        if let Some(raw_single) = extracted.single {
            let trimmed: &str = raw_single.trim_ascii();
            let tb: &[u8] = trimmed.as_bytes();
            if tb.len() == 51 && tb[32] == BYTE_DASH && tb[49] == BYTE_DASH {
                let tid_arr: &[u8; 32] = unsafe { &*tb.as_ptr().cast::<[u8; 32]>() };
                let sid_arr: &[u8; 16] = unsafe { &*tb.as_ptr().add(33).cast::<[u8; 16]>() };
                if let Some(parsed_state) = parse_single_sample_byte(tb[50])
                    && is_valid_nonzero_lower_hex_32(tid_arr)
                    && is_valid_nonzero_lower_hex_16(sid_arr)
                {
                    let tid_copy: [u8; 32] = *tid_arr;
                    let (sid_copy, parent_copy): ([u8; 16], Option<[u8; 16]>) =
                        if inner.create_child_span {
                            (encode_hex_u64(next_nonzero_u64()), Some(*sid_arr))
                        } else {
                            (*sid_arr, None)
                        };
                    stripe.single_header_parsed.fetch_add(1, Ordering::Relaxed);
                    let mut final_state: B3SampleState = parsed_state;
                    if final_state == B3SampleState::Debug && !inner.honor_debug_flag {
                        final_state = B3SampleState::Accept;
                    }
                    if final_state == B3SampleState::Accept {
                        stripe.sampled_accepted.fetch_add(1, Ordering::Relaxed);
                    } else if final_state == B3SampleState::Deny {
                        stripe.sampled_denied.fetch_add(1, Ordering::Relaxed);
                    } else {
                        stripe.debug_flagged.fetch_add(1, Ordering::Relaxed);
                    }
                    let trace_str: &str = unsafe { from_utf8_unchecked(&tid_copy) };
                    let span_str: &str = unsafe { from_utf8_unchecked(&sid_copy) };
                    let parent_str: Option<&str> = parent_copy
                        .as_ref()
                        .map(|p: &[u8; 16]| unsafe { from_utf8_unchecked(p) });
                    put_b3_context_slices(
                        ctx,
                        trace_str,
                        span_str,
                        parent_str,
                        final_state,
                        B3Origin::SingleHeader,
                    );
                    if inner.w3c_traceparent_bridge {
                        let mut tp_buf: [MaybeUninit<u8>; B3_SINGLE_STACK_CAP] =
                            [const { MaybeUninit::uninit() }; B3_SINGLE_STACK_CAP];
                        let is_sampled: bool = final_state == B3SampleState::Accept
                            || final_state == B3SampleState::Debug;
                        let tp_str: &str = format_w3c_traceparent_stack(
                            &tid_copy,
                            &sid_copy,
                            is_sampled,
                            &mut tp_buf,
                        );
                        set_header_reuse(
                            ctx.get_mut_request().get_mut_headers(),
                            HEADER_TRACEPARENT,
                            tp_str,
                        );
                        stripe.w3c_bridged_out.fetch_add(1, Ordering::Relaxed);
                    }
                    return true;
                }
            }
        }
        let mut short_sample_hint: Option<B3SampleState> = None;
        let mut parsed_opt: Option<ParsedB3Fields> = None;
        let mut saw_invalid_b3: bool = false;
        if let Some(raw_single) = extracted.single {
            if let Some(short_state) = parse_b3_single_short_sample(raw_single) {
                short_sample_hint = Some(short_state);
            } else if let Some(parsed) = parse_b3_single_full(raw_single, inner.pad_64bit_to_128bit)
            {
                stripe.single_header_parsed.fetch_add(1, Ordering::Relaxed);
                parsed_opt = Some(parsed);
            } else {
                saw_invalid_b3 = true;
            }
        } else if extracted.trace_id.is_some()
            || extracted.span_id.is_some()
            || extracted.parent_span_id.is_some()
            || extracted.sampled.is_some()
            || extracted.flags.is_some()
        {
            if extracted.trace_id.is_none()
                && extracted.span_id.is_none()
                && extracted.parent_span_id.is_none()
            {
                if let Some(hint) = parse_multi_sample_state(extracted.sampled, extracted.flags) {
                    short_sample_hint = Some(hint);
                } else {
                    saw_invalid_b3 = true;
                }
            } else if let Some(parsed) = parse_b3_multi_fields(
                extracted.trace_id,
                extracted.span_id,
                extracted.parent_span_id,
                extracted.sampled,
                extracted.flags,
                inner.pad_64bit_to_128bit,
            ) {
                stripe.multi_header_parsed.fetch_add(1, Ordering::Relaxed);
                parsed_opt = Some(parsed);
            } else {
                saw_invalid_b3 = true;
            }
        }
        if saw_invalid_b3 {
            stripe.invalid_headers.fetch_add(1, Ordering::Relaxed);
            if inner.invalid_policy == B3InvalidPolicy::Enforce {
                stripe.rejected_requests.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        }
        let mut fields: ParsedB3Fields = if let Some(parsed) = parsed_opt {
            parsed
        } else if inner.w3c_traceparent_bridge
            && let Some(raw_tp) = extracted.traceparent
            && let Some(mut bridged) = parse_w3c_traceparent_fields(raw_tp)
        {
            if let Some(hint) = short_sample_hint {
                bridged.sample_state = hint;
            }
            stripe.w3c_bridged_in.fetch_add(1, Ordering::Relaxed);
            bridged
        } else {
            stripe.generated_traces.fetch_add(1, Ordering::Relaxed);
            let (r0, r1, r2): (u64, u64, u64) = next_nonzero_u64_triple();
            let (trace_buf, trace_len): ([u8; 32], usize) = if inner.generate_128bit_trace_id {
                (encode_hex_u128(r0, r1), B3_TRACE_ID_128_LEN)
            } else {
                let mut buf: [u8; 32] = [BYTE_ZERO; 32];
                let tid64: [u8; 16] = encode_hex_u64(r0);
                unsafe {
                    copy_nonoverlapping(tid64.as_ptr(), buf.as_mut_ptr(), 16);
                }
                (buf, B3_TRACE_ID_64_LEN)
            };
            let span_buf: [u8; 16] = encode_hex_u64(r2);
            let initial_state: B3SampleState = short_sample_hint.unwrap_or(B3SampleState::Defer);
            ParsedB3Fields {
                trace_buf,
                trace_len,
                span_buf,
                parent_buf: None,
                sample_state: initial_state,
                origin: B3Origin::Generated,
            }
        };
        if inner.create_child_span && fields.origin != B3Origin::Generated {
            fields.parent_buf = Some(fields.span_buf);
            fields.span_buf = encode_hex_u64(next_nonzero_u64());
        }
        let trace_slice: &[u8] = &fields.trace_buf[..fields.trace_len];
        let mut final_state: B3SampleState = fields.sample_state;
        if final_state == B3SampleState::Debug && !inner.honor_debug_flag {
            final_state = B3SampleState::Accept;
        }
        if final_state == B3SampleState::Defer {
            final_state = decide_sampling_state(
                inner.sampling_bps,
                inner.deterministic_sampling,
                trace_slice,
            );
        }
        if final_state == B3SampleState::Accept {
            stripe.sampled_accepted.fetch_add(1, Ordering::Relaxed);
        } else if final_state == B3SampleState::Deny {
            stripe.sampled_denied.fetch_add(1, Ordering::Relaxed);
        } else {
            stripe.debug_flagged.fetch_add(1, Ordering::Relaxed);
        }
        let trace_str: &str = unsafe { from_utf8_unchecked(trace_slice) };
        let span_str: &str = unsafe { from_utf8_unchecked(&fields.span_buf) };
        let parent_str: Option<&str> = fields
            .parent_buf
            .as_ref()
            .map(|p: &[u8; 16]| unsafe { from_utf8_unchecked(p) });
        put_b3_context_slices(
            ctx,
            trace_str,
            span_str,
            parent_str,
            final_state,
            fields.origin,
        );
        if inner.w3c_traceparent_bridge && fields.origin != B3Origin::W3cBridge {
            let mut tp_buf: [MaybeUninit<u8>; B3_SINGLE_STACK_CAP] =
                [const { MaybeUninit::uninit() }; B3_SINGLE_STACK_CAP];
            let is_sampled: bool =
                matches!(final_state, B3SampleState::Accept | B3SampleState::Debug);
            let tp_str: &str = format_w3c_traceparent_stack(
                trace_slice,
                &fields.span_buf,
                is_sampled,
                &mut tp_buf,
            );
            set_header_reuse(
                ctx.get_mut_request().get_mut_headers(),
                HEADER_TRACEPARENT,
                tp_str,
            );
            stripe.w3c_bridged_out.fetch_add(1, Ordering::Relaxed);
        }
        true
    }

    /// Emits configured outbound Zipkin B3 (and optional W3C `traceparent`) response headers for `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    pub fn apply_response(&self, ctx: &mut Context) {
        let Self { inner } = self;
        if !inner.emit_response_headers {
            return;
        }
        let mut single_buf: [MaybeUninit<u8>; B3_SINGLE_STACK_CAP] =
            [const { MaybeUninit::uninit() }; B3_SINGLE_STACK_CAP];
        let mut tp_buf: [MaybeUninit<u8>; B3_SINGLE_STACK_CAP] =
            [const { MaybeUninit::uninit() }; B3_SINGLE_STACK_CAP];
        let mut trace_copy: [MaybeUninit<u8>; 32] = [const { MaybeUninit::uninit() }; 32];
        let mut span_copy: [MaybeUninit<u8>; 16] = [const { MaybeUninit::uninit() }; 16];
        let mut parent_copy: [MaybeUninit<u8>; 16] = [const { MaybeUninit::uninit() }; 16];
        let (trace_len, has_parent, sample_state, single_len, tp_ready): (
            usize,
            bool,
            B3SampleState,
            usize,
            bool,
        ) = {
            let Some(b3) = find_b3_context_ref(ctx) else {
                return;
            };
            let tid_bytes: &[u8] = b3.get_trace_id().as_bytes();
            let sid_bytes: &[u8] = b3.get_span_id().as_bytes();
            let tlen: usize = tid_bytes.len();
            let parent_opt: Option<&[u8]> = b3.parent_span_id.as_deref().map(str::as_bytes);
            if inner.emit_format != B3HeaderFormat::Single {
                unsafe {
                    copy_nonoverlapping(
                        tid_bytes.as_ptr(),
                        trace_copy.as_mut_ptr().cast::<u8>(),
                        tlen,
                    );
                    copy_nonoverlapping(
                        sid_bytes.as_ptr(),
                        span_copy.as_mut_ptr().cast::<u8>(),
                        sid_bytes.len(),
                    );
                    if let Some(pb) = parent_opt {
                        copy_nonoverlapping(
                            pb.as_ptr(),
                            parent_copy.as_mut_ptr().cast::<u8>(),
                            pb.len(),
                        );
                    }
                }
            }
            let state: B3SampleState = b3.get_sample_state();
            let slen: usize = if inner.emit_format != B3HeaderFormat::Multi {
                format_b3_single_stack(tid_bytes, sid_bytes, state, parent_opt, &mut single_buf)
                    .len()
            } else {
                0
            };
            let emit_tp: bool = inner.w3c_traceparent_bridge;
            if emit_tp {
                let _: &str = format_w3c_traceparent_stack(
                    tid_bytes,
                    sid_bytes,
                    matches!(state, B3SampleState::Accept | B3SampleState::Debug),
                    &mut tp_buf,
                );
            }
            (tlen, parent_opt.is_some(), state, slen, emit_tp)
        };
        let resp_headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
        let skip_probe: bool = resp_headers.is_empty();
        let mut single_opt: Option<&str> = if single_len > 0 {
            Some(unsafe {
                from_utf8_unchecked(from_raw_parts(single_buf.as_ptr().cast::<u8>(), single_len))
            })
        } else {
            None
        };
        let mut trace_opt: Option<&str> = None;
        let mut span_opt: Option<&str> = None;
        let mut parent_opt: Option<&str> = None;
        let mut sampled_opt: Option<&str> = None;
        let mut flags_opt: Option<&str> = None;
        if inner.emit_format != B3HeaderFormat::Single {
            trace_opt = Some(unsafe {
                from_utf8_unchecked(from_raw_parts(trace_copy.as_ptr().cast::<u8>(), trace_len))
            });
            span_opt = Some(unsafe {
                from_utf8_unchecked(from_raw_parts(span_copy.as_ptr().cast::<u8>(), 16))
            });
            if has_parent {
                parent_opt = Some(unsafe {
                    from_utf8_unchecked(from_raw_parts(parent_copy.as_ptr().cast::<u8>(), 16))
                });
            }
            match sample_state {
                B3SampleState::Accept => sampled_opt = Some(B3_VAL_ONE),
                B3SampleState::Deny => sampled_opt = Some(B3_VAL_ZERO),
                B3SampleState::Debug => flags_opt = Some(B3_VAL_ONE),
                B3SampleState::Defer => {}
            }
        }
        let mut tp_opt: Option<&str> = if tp_ready {
            Some(unsafe {
                from_utf8_unchecked(from_raw_parts(
                    tp_buf.as_ptr().cast::<u8>(),
                    TRACEPARENT_LEN,
                ))
            })
        } else {
            None
        };
        let mut scanned_small: bool = false;
        if !skip_probe && resp_headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
            scanned_small = true;
            for (k, vals) in resp_headers.iter_mut() {
                let matched: Option<&str> = match k.len() {
                    2 if k.as_str() == B3_WIRE_SINGLE => single_opt.take(),
                    10 if k.as_str() == B3_WIRE_FLAGS => flags_opt.take(),
                    11 if k.as_str() == B3_WIRE_SPAN_ID => span_opt.take(),
                    11 if k.as_str() == HEADER_TRACEPARENT => tp_opt.take(),
                    12 if k.as_str() == B3_WIRE_TRACE_ID => trace_opt.take(),
                    12 if k.as_str() == B3_WIRE_SAMPLED => sampled_opt.take(),
                    17 if k.as_str() == B3_WIRE_PARENT_SPAN_ID => parent_opt.take(),
                    _ => None,
                };
                if let Some(val) = matched {
                    overwrite_deque_reuse(vals, val);
                }
            }
        }
        let insert_only: bool = skip_probe || scanned_small;
        if let Some(single_str) = single_opt {
            set_header_fast(resp_headers, B3_WIRE_SINGLE, single_str, insert_only);
        }
        if let Some(trace_str) = trace_opt {
            set_header_fast(resp_headers, B3_WIRE_TRACE_ID, trace_str, insert_only);
        }
        if let Some(span_str) = span_opt {
            set_header_fast(resp_headers, B3_WIRE_SPAN_ID, span_str, insert_only);
        }
        if let Some(parent_str) = parent_opt {
            set_header_fast(
                resp_headers,
                B3_WIRE_PARENT_SPAN_ID,
                parent_str,
                insert_only,
            );
        }
        if let Some(sampled_str) = sampled_opt {
            set_header_fast(resp_headers, B3_WIRE_SAMPLED, sampled_str, insert_only);
        }
        if let Some(flags_str) = flags_opt {
            set_header_fast(resp_headers, B3_WIRE_FLAGS, flags_str, insert_only);
        }
        let stripe: &B3TelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        if let Some(tp_str) = tp_opt {
            set_header_fast(resp_headers, HEADER_TRACEPARENT, tp_str, insert_only);
        }
        if tp_ready {
            stripe.w3c_bridged_out.fetch_add(1, Ordering::Relaxed);
        }
        stripe
            .response_headers_emitted
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Aggregates a point-in-time [`B3PropagationMetricsSnapshot`] across all 32 cache-line-aligned telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `B3PropagationMetricsSnapshot` - Aggregated counter snapshot.
    pub fn metrics_snapshot(&self) -> B3PropagationMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: B3PropagationMetricsSnapshot = B3PropagationMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.single_header_parsed += stripe.single_header_parsed.load(Ordering::Relaxed);
            snap.multi_header_parsed += stripe.multi_header_parsed.load(Ordering::Relaxed);
            snap.w3c_bridged_in += stripe.w3c_bridged_in.load(Ordering::Relaxed);
            snap.w3c_bridged_out += stripe.w3c_bridged_out.load(Ordering::Relaxed);
            snap.generated_traces += stripe.generated_traces.load(Ordering::Relaxed);
            snap.invalid_headers += stripe.invalid_headers.load(Ordering::Relaxed);
            snap.rejected_requests += stripe.rejected_requests.load(Ordering::Relaxed);
            snap.sampled_accepted += stripe.sampled_accepted.load(Ordering::Relaxed);
            snap.sampled_denied += stripe.sampled_denied.load(Ordering::Relaxed);
            snap.debug_flagged += stripe.debug_flagged.load(Ordering::Relaxed);
            snap.response_headers_emitted +=
                stripe.response_headers_emitted.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Process-wide lifecycle controller and [`Context`] accessor facade for `hyperlane-plugin-b3-propagation`.
impl B3PropagationPlugin {
    /// Compiles `config` and installs the process-wide [`B3PropagationEngine`] once.
    ///
    /// # Arguments
    ///
    /// - `B3PropagationConfig` - B3 propagation configuration.
    ///
    /// # Returns
    ///
    /// - `Result<B3PropagationEngine, B3PropagationError>` - Installed global engine handle or error.
    pub fn init(config: B3PropagationConfig) -> Result<B3PropagationEngine, B3PropagationError> {
        let engine: B3PropagationEngine = B3PropagationEngine::compile(config)?;
        let handle: B3PropagationEngine = engine.clone();
        B3_PROPAGATION_ENGINE
            .set(engine)
            .map_err(|_: B3PropagationEngine| B3PropagationError::AlreadyInitialized)?;
        Ok(handle)
    }

    /// Returns the installed global [`B3PropagationEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static B3PropagationEngine>` - Active engine reference, or `None`.
    #[inline]
    pub fn get() -> Option<&'static B3PropagationEngine> {
        B3_PROPAGATION_ENGINE.get()
    }

    /// Returns the active [`B3Context`] stored in `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<B3Context>` - Cloned active [`B3Context`], or `None`.
    #[inline]
    pub fn get_b3_context(ctx: &Context) -> Option<B3Context> {
        find_b3_context_ref(ctx).cloned()
    }

    /// Stores or overwrites the active [`B3Context`] in `ctx`, reusing any unique slot in place.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `B3Context` - B3 context to attach.
    #[inline]
    pub fn set_b3_context(ctx: &mut Context, b3: B3Context) {
        put_b3_context_slices(
            ctx,
            b3.get_trace_id().as_str(),
            b3.get_span_id().as_str(),
            b3.parent_span_id.as_deref(),
            b3.get_sample_state(),
            b3.get_origin(),
        );
    }

    /// Formats the active [`B3Context`] stored in `ctx` as a compact `b3` single header string.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Formatted `b3` single header value, or `None` when absent.
    #[inline]
    pub fn format_b3_single(ctx: &Context) -> Option<String> {
        find_b3_context_ref(ctx).map(B3Context::format_b3_single)
    }

    /// Derives a fresh child [`B3Context`] from the active context stored in `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<B3Context>` - Derived child span context, or `None` when absent.
    #[inline]
    pub fn child_span(ctx: &Context) -> Option<B3Context> {
        find_b3_context_ref(ctx).map(B3Context::child_span)
    }

    /// Returns a point-in-time telemetry snapshot from the global engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<B3PropagationMetricsSnapshot>` - Telemetry snapshot, or `None`.
    #[inline]
    pub fn metrics_snapshot() -> Option<B3PropagationMetricsSnapshot> {
        Self::get().map(B3PropagationEngine::metrics_snapshot)
    }
}

/// Implements [`ServerHook`] for [`B3PropagationRequestHook`] (`#[request_middleware(-131)]`).
impl ServerHook for B3PropagationRequestHook {
    /// Constructs a per-request [`B3PropagationRequestHook`].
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

    /// Synchronously extracts or originates B3 trace context without constructing an async future.
    ///
    /// Falls back to async [`ServerHook::handle`] only when [`B3InvalidPolicy::Enforce`] rejects a malformed header.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when accepted, or `None` when rejected under `Enforce`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = B3PropagationPlugin::get() else {
            return Some(Status::Continue);
        };
        if engine.apply_request(ctx) {
            return Some(Status::Continue);
        }
        stash_b3_rejected(ctx);
        None
    }

    /// Sends the frozen HTTP/1.1 `400 Bad Request` wire frame (or H2/H3 fallback) for enforce-mode rejections.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` on enforce rejection; `Status::Continue` otherwise.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = B3PropagationPlugin::get() else {
            return Status::Continue;
        };
        let rejected: bool = take_b3_rejected(ctx) || !engine.apply_request(ctx);
        if !rejected {
            return Status::Continue;
        }
        if ctx.get_request().get_version().is_http1_1() {
            ctx.get_mut_response()
                .set_status_code(HttpStatus::BadRequest.code());
            let wire: &[u8] = if ctx.get_request().get_method().is_head() {
                &engine.inner.reject_head_wire
            } else {
                engine.reject_wire()
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return Status::Reject;
        }
        ctx.get_mut_response()
            .set_status_code(HttpStatus::BadRequest.code())
            .set_header(CONTENT_TYPE, TEXT_PLAIN)
            .set_body(engine.reject_body().as_bytes());
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        Status::Reject
    }
}

/// Implements [`ServerHook`] for [`B3PropagationResponseHook`] (`#[response_middleware(-35)]`).
impl ServerHook for B3PropagationResponseHook {
    /// Constructs a per-response [`B3PropagationResponseHook`].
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

    /// Synchronously emits configured outbound Zipkin B3 and optional W3C `traceparent` headers.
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
        let Some(engine) = B3PropagationPlugin::get() else {
            return Some(Status::Continue);
        };
        engine.apply_response(ctx);
        Some(Status::Continue)
    }

    /// Emits configured outbound Zipkin B3 and optional W3C `traceparent` headers.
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
