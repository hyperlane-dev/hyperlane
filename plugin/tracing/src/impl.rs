use super::*;

/// Inherent implementation of [`TraceContext`].
impl TraceContext {
    /// Generates a non-zero 128-bit W3C trace ID encoded as 32 lowercase hexadecimal characters.
    ///
    /// # Returns
    ///
    /// - `String` - 32-character hex trace ID.
    #[inline]
    pub fn generate_trace_id() -> String {
        let buf: [u8; 32] = generate_trace_id_bytes();
        from_utf8(&buf).unwrap_or_default().to_owned()
    }

    /// Generates a non-zero 64-bit W3C span ID encoded as 16 lowercase hexadecimal characters.
    ///
    /// # Returns
    ///
    /// - `String` - 16-character hex span ID.
    #[inline]
    pub fn generate_span_id() -> String {
        let buf: [u8; 16] = generate_span_id_bytes();
        from_utf8(&buf).unwrap_or_default().to_owned()
    }

    /// Parses a W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`) in a single branchless pass.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `traceparent` header value.
    ///
    /// # Returns
    ///
    /// - `Option<(String, String, bool)>` - `(trace_id, parent_span_id, sampled)` when valid.
    #[inline]
    pub fn parse_traceparent(header: &str) -> Option<(String, String, bool)> {
        let trimmed: &str = header.trim();
        let bytes: &[u8; TRACEPARENT_LEN] = trimmed.as_bytes().try_into().ok()?;
        if bytes[2] != BYTE_DASH || bytes[35] != BYTE_DASH || bytes[52] != BYTE_DASH {
            return None;
        }
        let ver_hi: u8 = HEX_DECODE_TABLE[bytes[0] as usize];
        let ver_lo: u8 = HEX_DECODE_TABLE[bytes[1] as usize];
        let flags_hi: u8 = HEX_DECODE_TABLE[bytes[53] as usize];
        let flags_lo: u8 = HEX_DECODE_TABLE[bytes[54] as usize];
        let meta_invalid: u8 = (ver_hi | ver_lo) | (flags_hi | flags_lo);
        let version: u8 = ((ver_hi & 0x0F) << 4) | (ver_lo & 0x0F);
        if (meta_invalid & 0x80) != 0 || version == TRACEPARENT_INVALID_VERSION {
            return None;
        }
        if let Some(valid_nonzero) = check_traceparent_lower_hex_simd(bytes) {
            if !valid_nonzero {
                return None;
            }
            return Some((
                trimmed[3..35].to_owned(),
                trimmed[36..52].to_owned(),
                (flags_lo & 0x01) != 0,
            ));
        }
        let (trace_bytes, parent_bytes, sampled): ([u8; 32], [u8; 16], bool) =
            parse_traceparent_stack(trimmed)?;
        let trace_id: String = unsafe { from_utf8_unchecked(&trace_bytes) }.to_owned();
        let parent_id: String = unsafe { from_utf8_unchecked(&parent_bytes) }.to_owned();
        Some((trace_id, parent_id, sampled))
    }

    /// Formats a W3C `traceparent` header string (`00-<trace_id>-<span_id>-<flags>`).
    ///
    /// # Arguments
    ///
    /// - `&str` - 32-char lowercase hex trace ID.
    /// - `&str` - 16-char lowercase hex span ID.
    /// - `bool` - Whether the trace is sampled.
    ///
    /// # Returns
    ///
    /// - `String` - Canonical 55-character `traceparent` value.
    #[inline]
    pub fn format_traceparent(trace_id: &str, span_id: &str, sampled: bool) -> String {
        let mut stack: [MaybeUninit<u8>; TRACEPARENT_LEN] =
            [MaybeUninit::uninit(); TRACEPARENT_LEN];
        if let Some(formatted) =
            format_traceparent_stack(trace_id.as_bytes(), span_id.as_bytes(), sampled, &mut stack)
        {
            return formatted.to_owned();
        }
        let flags: &str = if sampled {
            TRACE_FLAGS_SAMPLED
        } else {
            TRACE_FLAGS_UNSAMPLED
        };
        let mut out: String = String::with_capacity(TRACEPARENT_LEN);
        out.push_str(TRACEPARENT_VERSION);
        out.push(CHAR_DASH);
        out.push_str(trace_id);
        out.push(CHAR_DASH);
        out.push_str(span_id);
        out.push(CHAR_DASH);
        out.push_str(flags);
        out
    }

    /// Formats this context as a canonical W3C `traceparent` header value.
    ///
    /// # Returns
    ///
    /// - `String` - Canonical `00-<trace_id>-<span_id>-<flags>` value.
    pub fn to_traceparent(&self) -> String {
        Self::format_traceparent(self.get_trace_id(), self.get_span_id(), self.get_sampled())
    }
}

/// Default construction for [`TracingConfig`].
impl Default for TracingConfig {
    /// Constructs a default [`TracingConfig`] emitting `traceparent`, `X-Request-Id`, and `Server-Timing`.
    fn default() -> Self {
        Self {
            emit_traceparent: true,
            emit_request_id: true,
            emit_server_timing: true,
            server_timing_label: DEFAULT_SERVER_TIMING_LABEL.to_owned(),
            default_sampled: true,
        }
    }
}

/// Inherent builders for [`TracingConfig`].
impl TracingConfig {
    /// Enables or disables emitting `Server-Timing` response headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to emit `Server-Timing`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_server_timing(mut self, enabled: bool) -> Self {
        self.set_emit_server_timing(enabled);
        self
    }

    /// Configures the default sampled flag for newly originated traces.
    ///
    /// # Arguments
    ///
    /// - `bool` - Default sampled flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_default_sampled(mut self, sampled: bool) -> Self {
        self.set_default_sampled(sampled);
        self
    }
}

/// Inherent implementation of [`TracingPlugin`].
impl TracingPlugin {
    /// Initializes the global [`TracingPlugin`] once with `config` and optional `exporters`.
    ///
    /// # Arguments
    ///
    /// - `TracingConfig` - Header propagation and timing configuration.
    /// - `Vec<Arc<dyn SpanExporter>>` - Span exporters invoked after response handling.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(config: TracingConfig, exporters: Vec<Arc<dyn SpanExporter>>) -> &'static Self {
        TRACING_PLUGIN.get_or_init(|| Self {
            config,
            exporters: Arc::new(exporters),
        })
    }

    /// Initializes the global [`TracingPlugin`] once with default configuration and no exporters.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init_default() -> &'static Self {
        Self::init(TracingConfig::default(), Vec::new())
    }

    /// Returns the initialized global [`TracingPlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        TRACING_PLUGIN.get()
    }

    /// Returns the active [`TracingConfig`].
    ///
    /// # Returns
    ///
    /// - `&TracingConfig` - Active tracing configuration.
    #[inline(always)]
    pub fn get_config(&self) -> &TracingConfig {
        let Self { config, .. } = self;
        config
    }

    /// Retrieves the active [`TraceContext`] stored in `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<TraceContext>` - Active trace context, if tracing ran on this request.
    #[inline]
    pub fn current(ctx: &Context) -> Option<TraceContext> {
        find_trace_context_ref(ctx).cloned()
    }

    /// Extracts or originates stack-allocated W3C trace/span identifiers and emits early response headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `PreparedTraceStart` - Extracted or newly originated trace identifiers.
    #[inline]
    fn prepare_and_emit_start(&self, ctx: &mut Context) -> PreparedTraceStart {
        let Self { config, .. } = self;
        let (raw_tp, raw_ts, raw_req_id): (Option<&str>, Option<&str>, Option<&str>) =
            extract_trace_headers(ctx.get_request().get_headers());
        let (trace_bytes, span_bytes, parent_bytes, sampled): (
            [u8; 32],
            [u8; 16],
            Option<[u8; 16]>,
            bool,
        ) = match raw_tp.and_then(parse_traceparent_stack) {
            Some((tid, pid, is_sampled)) => (tid, generate_span_id_bytes(), Some(pid), is_sampled),
            None => {
                let (tid, sid): ([u8; 32], [u8; 16]) = generate_trace_and_span_id_bytes();
                (tid, sid, None, config.get_default_sampled())
            }
        };
        let tracestate: Option<String> = raw_ts.map(str::to_owned);
        let mut req_id_stack: [MaybeUninit<u8>; REQ_ID_STACK_CAP] =
            [const { MaybeUninit::uninit() }; REQ_ID_STACK_CAP];
        let mut req_id_stack_len: usize = 0;
        let mut req_id_overflow: Option<String> = None;
        if let Some(id) = raw_req_id.filter(|id: &&str| !id.trim().is_empty()) {
            let id_bytes: &[u8] = id.as_bytes();
            if id_bytes.len() <= REQ_ID_STACK_CAP {
                unsafe {
                    ptr::copy_nonoverlapping(
                        id_bytes.as_ptr(),
                        req_id_stack.as_mut_ptr().cast::<u8>(),
                        id_bytes.len(),
                    );
                }
                req_id_stack_len = id_bytes.len();
            } else {
                req_id_overflow = Some(id.to_owned());
            }
        }
        let emit_tp: bool = config.get_emit_traceparent();
        let emit_req: bool = config.get_emit_request_id();
        let req_str: &str = if req_id_stack_len > 0 {
            unsafe {
                from_utf8_unchecked(from_raw_parts(
                    req_id_stack.as_ptr().cast::<u8>(),
                    req_id_stack_len,
                ))
            }
        } else if let Some(ref overflow) = req_id_overflow {
            overflow.as_str()
        } else {
            unsafe { from_utf8_unchecked(&trace_bytes) }
        };
        if emit_tp && emit_req {
            let mut tp_buf: [MaybeUninit<u8>; TRACEPARENT_LEN] =
                [MaybeUninit::uninit(); TRACEPARENT_LEN];
            let tp_str: &str =
                format_traceparent_fixed(&trace_bytes, &span_bytes, sampled, &mut tp_buf);
            let resp_headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
            set_resp_header_reuse(resp_headers, HEADER_TRACEPARENT, tp_str);
            set_resp_header_reuse(resp_headers, X_REQUEST_ID, req_str);
        } else if emit_tp {
            let mut tp_buf: [MaybeUninit<u8>; TRACEPARENT_LEN] =
                [MaybeUninit::uninit(); TRACEPARENT_LEN];
            let tp_str: &str =
                format_traceparent_fixed(&trace_bytes, &span_bytes, sampled, &mut tp_buf);
            set_resp_header_reuse(
                ctx.get_mut_response().get_mut_headers(),
                HEADER_TRACEPARENT,
                tp_str,
            );
        } else if emit_req {
            set_resp_header_reuse(
                ctx.get_mut_response().get_mut_headers(),
                X_REQUEST_ID,
                req_str,
            );
        }
        PreparedTraceStart {
            trace_bytes,
            span_bytes,
            parent_bytes,
            sampled,
            req_id_stack,
            req_id_stack_len,
            req_id_overflow,
            tracestate,
        }
    }

    /// Stores request start `Instant` in `ctx`, reusing any unique existing `Arc` slot or pooled key buffer.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Request context.
    /// - `Instant` - Request entry timestamp.
    #[inline(always)]
    fn put_started_at(ctx: &mut Context, value: Instant) {
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if attrs.len() <= 3 && attrs.capacity() <= 16 {
            for (k, slot) in attrs.iter_mut() {
                if k == ATTR_TRACE_STARTED_AT_MAP_KEY {
                    if let Some(any_mut) = Arc::get_mut(slot)
                        && let Some(existing) = any_mut.downcast_mut::<Instant>()
                    {
                        *existing = value;
                        return;
                    }
                    *slot = Arc::new(value);
                    return;
                }
            }
        } else if let Some(slot) = attrs.get_mut(ATTR_TRACE_STARTED_AT_MAP_KEY) {
            if let Some(any_mut) = Arc::get_mut(slot)
                && let Some(existing) = any_mut.downcast_mut::<Instant>()
            {
                *existing = value;
                return;
            }
            *slot = Arc::new(value);
            return;
        }
        ctx.set_attribute(ATTR_TRACE_STARTED_AT, value);
    }

    /// Stores or updates [`TraceContext`] in `ctx` from stack slices, reusing unique `Arc` and `String` buffers in place.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Request context.
    /// - `&str` - 32-char lowercase hex trace ID.
    /// - `&str` - 16-char lowercase hex span ID.
    /// - `Option<&str>` - Optional 16-char parent span ID.
    /// - `&str` - Resolved correlation `X-Request-Id` slice.
    /// - `bool` - W3C sampled flag.
    /// - `Option<String>` - Optional incoming `tracestate`.
    #[inline]
    fn store_trace_context_in_place(
        ctx: &mut Context,
        trace_str: &str,
        span_str: &str,
        parent_str: Option<&str>,
        req_id_str: &str,
        sampled: bool,
        tracestate: Option<String>,
    ) {
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if !attrs.is_empty() {
            let slot_opt: Option<&mut ArcAnySendSync> = if attrs.capacity() <= 7 {
                let mut found: Option<&mut ArcAnySendSync> = None;
                for (k, v) in attrs.iter_mut() {
                    if k == ATTR_TRACE_CONTEXT_MAP_KEY {
                        found = Some(v);
                        break;
                    }
                }
                found
            } else {
                attrs.get_mut(ATTR_TRACE_CONTEXT_MAP_KEY)
            };
            if let Some(slot) = slot_opt {
                if let Some(any_mut) = Arc::get_mut(slot)
                    && let Some(existing) = any_mut.downcast_mut::<TraceContext>()
                {
                    reuse_string(&mut existing.trace_id, trace_str);
                    reuse_string(&mut existing.span_id, span_str);
                    reuse_opt_string(&mut existing.parent_span_id, parent_str);
                    reuse_string(&mut existing.request_id, req_id_str);
                    existing.sampled = sampled;
                    existing.tracestate = tracestate;
                    return;
                }
                *slot = Arc::new(TraceContext {
                    trace_id: trace_str.to_owned(),
                    span_id: span_str.to_owned(),
                    parent_span_id: parent_str.map(str::to_owned),
                    request_id: req_id_str.to_owned(),
                    sampled,
                    tracestate,
                });
                return;
            }
        }
        ctx.set_attribute(
            ATTR_TRACE_CONTEXT,
            TraceContext {
                trace_id: trace_str.to_owned(),
                span_id: span_str.to_owned(),
                parent_span_id: parent_str.map(str::to_owned),
                request_id: req_id_str.to_owned(),
                sampled,
                tracestate,
            },
        );
    }

    /// Starts tracing on `ctx` directly for hook invocation, reusing unique attribute slots without heap allocation.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request context.
    #[inline]
    pub(crate) fn start_request_hook(&self, ctx: &mut Context) {
        let Self {
            config, exporters, ..
        } = self;
        let prepared: PreparedTraceStart = self.prepare_and_emit_start(ctx);
        let trace_str: &str = from_utf8(&prepared.trace_bytes).unwrap_or_default();
        let span_str: &str = from_utf8(&prepared.span_bytes).unwrap_or_default();
        let parent_str: Option<&str> = prepared
            .parent_bytes
            .as_ref()
            .and_then(|pid: &[u8; 16]| from_utf8(pid).ok());
        let req_id_str: &str = if prepared.req_id_stack_len > 0 {
            unsafe {
                from_utf8_unchecked(from_raw_parts(
                    prepared.req_id_stack.as_ptr().cast::<u8>(),
                    prepared.req_id_stack_len,
                ))
            }
        } else if let Some(ref overflow) = prepared.req_id_overflow {
            overflow.as_str()
        } else {
            trace_str
        };
        Self::store_trace_context_in_place(
            ctx,
            trace_str,
            span_str,
            parent_str,
            req_id_str,
            prepared.sampled,
            prepared.tracestate,
        );
        if config.get_emit_server_timing() || !exporters.is_empty() {
            Self::put_started_at(ctx, Instant::now());
        }
    }

    /// Starts tracing on `ctx`, parsing or originating W3C Trace Context and seeding response headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `TraceContext` - Established trace context.
    pub fn start_request(&self, ctx: &mut Context) -> TraceContext {
        let prepared: PreparedTraceStart = self.prepare_and_emit_start(ctx);
        let trace_str: &str = from_utf8(&prepared.trace_bytes).unwrap_or_default();
        let span_str: &str = from_utf8(&prepared.span_bytes).unwrap_or_default();
        let parent_str: Option<&str> = prepared
            .parent_bytes
            .as_ref()
            .and_then(|pid: &[u8; 16]| from_utf8(pid).ok());
        let trace_id: String = trace_str.to_owned();
        let span_id: String = span_str.to_owned();
        let parent_span_id: Option<String> = parent_str.map(str::to_owned);
        let request_id: String = if prepared.req_id_stack_len > 0 {
            unsafe {
                from_utf8_unchecked(from_raw_parts(
                    prepared.req_id_stack.as_ptr().cast::<u8>(),
                    prepared.req_id_stack_len,
                ))
            }
            .to_owned()
        } else if let Some(overflow) = prepared.req_id_overflow {
            overflow
        } else {
            trace_id.clone()
        };
        let trace_ctx: TraceContext = TraceContext {
            trace_id,
            span_id,
            parent_span_id,
            request_id,
            sampled: prepared.sampled,
            tracestate: prepared.tracestate,
        };
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if !attrs.is_empty()
            && let Some(slot) = attrs.get_mut(ATTR_TRACE_CONTEXT_MAP_KEY)
            && let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<TraceContext>()
        {
            reuse_string(&mut existing.trace_id, trace_ctx.get_trace_id());
            reuse_string(&mut existing.span_id, trace_ctx.get_span_id());
            reuse_opt_string(
                &mut existing.parent_span_id,
                trace_ctx.parent_span_id.as_deref(),
            );
            reuse_string(&mut existing.request_id, trace_ctx.get_request_id());
            existing.sampled = trace_ctx.get_sampled();
            reuse_opt_string(&mut existing.tracestate, trace_ctx.tracestate.as_deref());
        } else {
            ctx.set_attribute(ATTR_TRACE_CONTEXT, trace_ctx.clone());
        }
        Self::put_started_at(ctx, Instant::now());
        trace_ctx
    }

    /// Finalizes tracing on `ctx`, setting `Server-Timing` and exporting a [`SpanRecord`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    pub fn finish_request(&self, ctx: &mut Context) {
        let Self {
            config, exporters, ..
        } = self;
        let resp_headers: &ResponseHeaders = ctx.get_response().get_headers();
        let emit_tp: bool = config.get_emit_traceparent();
        let emit_req_id: bool = config.get_emit_request_id();
        let (has_tp, has_req_id): (bool, bool) =
            check_resp_headers_present(resp_headers, emit_tp, emit_req_id);
        let need_tp: bool = emit_tp && !has_tp;
        let need_req_id: bool = emit_req_id && !has_req_id;
        let need_timing: bool = config.get_emit_server_timing();
        let has_exporters: bool = !exporters.is_empty();
        if !need_tp && !need_req_id && !need_timing && !has_exporters {
            return;
        }
        if !need_tp && !need_req_id && !has_exporters {
            let (trace_ctx_opt, started_opt): (Option<&TraceContext>, Option<Instant>) =
                find_trace_attrs(ctx, true);
            if trace_ctx_opt.is_none() {
                return;
            }
            let duration_us: u64 = started_opt
                .map(|started: Instant| started.elapsed().as_micros().min(u64::MAX as u128) as u64)
                .unwrap_or(0);
            let mut timing_buf: [MaybeUninit<u8>; SERVER_TIMING_STACK_CAP] =
                [MaybeUninit::uninit(); SERVER_TIMING_STACK_CAP];
            let resp_headers_mut: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
            if let Some(timing_str) = format_server_timing_stack(
                config.get_server_timing_label(),
                duration_us,
                &mut timing_buf,
            ) {
                set_resp_header_reuse(resp_headers_mut, SERVER_TIMING, timing_str);
            } else {
                let dur_ms: f64 = (duration_us as f64) / 1_000.0;
                let header_val: String =
                    format!("{};dur={dur_ms:.2}", config.get_server_timing_label());
                set_resp_header_reuse(resp_headers_mut, SERVER_TIMING, &header_val);
            }
            return;
        }
        let mut tp_buf: [MaybeUninit<u8>; TRACEPARENT_LEN] =
            [MaybeUninit::uninit(); TRACEPARENT_LEN];
        let mut tp_fallback: Option<String> = None;
        let mut req_id_copy: Option<String> = None;
        let mut export_record: Option<SpanRecord> = None;
        let duration_us: u64 = {
            let (trace_ctx_opt, started_opt): (Option<&TraceContext>, Option<Instant>) =
                find_trace_attrs(ctx, need_timing || has_exporters);
            let Some(trace_ctx) = trace_ctx_opt else {
                return;
            };
            let elapsed_us: u64 = if need_timing || has_exporters {
                started_opt
                    .map(|started: Instant| {
                        started.elapsed().as_micros().min(u64::MAX as u128) as u64
                    })
                    .unwrap_or(0)
            } else {
                0
            };
            if need_tp
                && format_traceparent_stack(
                    trace_ctx.get_trace_id().as_bytes(),
                    trace_ctx.get_span_id().as_bytes(),
                    trace_ctx.get_sampled(),
                    &mut tp_buf,
                )
                .is_none()
            {
                tp_fallback = Some(trace_ctx.to_traceparent());
            }
            if need_req_id {
                req_id_copy = Some(trace_ctx.get_request_id().clone());
            }
            if has_exporters {
                export_record = Some(SpanRecord {
                    trace_id: trace_ctx.get_trace_id().clone(),
                    span_id: trace_ctx.get_span_id().clone(),
                    parent_span_id: trace_ctx.get_parent_span_id(),
                    request_id: trace_ctx.get_request_id().clone(),
                    method: ctx.get_request().get_method().to_string(),
                    path: ctx.get_request().get_path().clone(),
                    status_code: ctx.get_response().get_status_code(),
                    duration_us: elapsed_us,
                    sampled: trace_ctx.get_sampled(),
                });
            }
            elapsed_us
        };
        if need_tp || need_req_id {
            let response: &mut Response = ctx.get_mut_response();
            if need_tp {
                if let Some(tp_str) = tp_fallback {
                    response.set_header(HEADER_TRACEPARENT, &tp_str);
                } else {
                    let tp_slice: &[u8] =
                        unsafe { from_raw_parts(tp_buf.as_ptr().cast::<u8>(), TRACEPARENT_LEN) };
                    response
                        .set_header(HEADER_TRACEPARENT, unsafe { from_utf8_unchecked(tp_slice) });
                }
            }
            if let Some(req_id) = req_id_copy {
                response.set_header(X_REQUEST_ID, &req_id);
            }
        }
        if need_timing {
            let mut timing_buf: [MaybeUninit<u8>; SERVER_TIMING_STACK_CAP] =
                [MaybeUninit::uninit(); SERVER_TIMING_STACK_CAP];
            let response: &mut Response = ctx.get_mut_response();
            if let Some(timing_str) = format_server_timing_stack(
                config.get_server_timing_label(),
                duration_us,
                &mut timing_buf,
            ) {
                response.set_header(SERVER_TIMING, timing_str);
            } else {
                let dur_ms: f64 = (duration_us as f64) / 1_000.0;
                let header_val: String =
                    format!("{};dur={dur_ms:.2}", config.get_server_timing_label());
                response.set_header(SERVER_TIMING, &header_val);
            }
        }
        if let Some(record) = export_record {
            for exporter in exporters.iter() {
                exporter.export(&record);
            }
        }
    }
}

/// Implements [`ServerHook`] for [`TracingRequestHook`].
impl ServerHook for TracingRequestHook {
    /// Constructs a per-request [`TracingRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously initializes W3C Trace Context and correlation headers without async futures.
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
        let Some(plugin) = TracingPlugin::get() else {
            return Some(Status::Continue);
        };
        plugin.start_request_hook(ctx);
        Some(Status::Continue)
    }

    /// Initializes W3C Trace Context and correlation headers at the very start of the pipeline.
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
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}

/// Implements [`ServerHook`] for [`TracingResponseHook`].
impl ServerHook for TracingResponseHook {
    /// Constructs a per-response [`TracingResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously records `Server-Timing` and exports the completed request span without async futures.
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
        let Some(plugin) = TracingPlugin::get() else {
            return Some(Status::Continue);
        };
        plugin.finish_request(ctx);
        Some(Status::Continue)
    }

    /// Records `Server-Timing` and exports the completed request span.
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
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
