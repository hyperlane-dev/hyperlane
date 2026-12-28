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
        let (trace_bytes, parent_bytes, sampled): ([u8; 32], [u8; 16], bool) =
            parse_traceparent_stack(header)?;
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
        let req_is_minted: bool = req_id_stack_len == 0 && req_id_overflow.is_none();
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
            set_resp_headers_pair_reuse(resp_headers, tp_str, req_str, req_is_minted);
        } else if emit_tp {
            let mut tp_buf: [MaybeUninit<u8>; TRACEPARENT_LEN] =
                [MaybeUninit::uninit(); TRACEPARENT_LEN];
            let tp_str: &str =
                format_traceparent_fixed(&trace_bytes, &span_bytes, sampled, &mut tp_buf);
            set_resp_header_reuse_trusted(
                ctx.get_mut_response().get_mut_headers(),
                HEADER_TRACEPARENT,
                tp_str,
            );
        } else if emit_req {
            if req_is_minted {
                set_resp_header_reuse_trusted(
                    ctx.get_mut_response().get_mut_headers(),
                    X_REQUEST_ID,
                    req_str,
                );
            } else {
                set_resp_header_reuse(
                    ctx.get_mut_response().get_mut_headers(),
                    X_REQUEST_ID,
                    req_str,
                );
            }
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

    /// Updates an existing `Instant` attribute slot in place, replacing the `Arc` if shared or mistyped.
    ///
    /// # Arguments
    ///
    /// - `&mut ArcAnySendSync` - Existing attribute slot.
    /// - `Instant` - Request start timestamp.
    #[inline(always)]
    fn update_started_slot(slot: &mut ArcAnySendSync, value: Instant) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<Instant>()
        {
            *existing = value;
        } else {
            *slot = Arc::new(value);
        }
    }

    /// Updates an existing [`TraceContext`] attribute slot in place, replacing the `Arc` if shared or mistyped.
    ///
    /// # Arguments
    ///
    /// - `&mut ArcAnySendSync` - Existing attribute slot.
    /// - `&str` - 32-char lowercase hex trace ID.
    /// - `&str` - 16-char lowercase hex span ID.
    /// - `Option<&str>` - Optional 16-char parent span ID.
    /// - `&str` - Resolved correlation `X-Request-Id` slice.
    /// - `bool` - W3C sampled flag.
    /// - `Option<String>` - Optional incoming `tracestate`.
    #[inline(always)]
    fn update_trace_slot(
        slot: &mut ArcAnySendSync,
        trace_str: &str,
        span_str: &str,
        parent_str: Option<&str>,
        req_id_str: &str,
        sampled: bool,
        tracestate: Option<String>,
    ) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<TraceContext>()
        {
            reuse_string(&mut existing.trace_id, trace_str);
            reuse_string(&mut existing.span_id, span_str);
            reuse_opt_string(&mut existing.parent_span_id, parent_str);
            reuse_string(&mut existing.request_id, req_id_str);
            existing.sampled = sampled;
            existing.tracestate = tracestate;
        } else {
            *slot = Arc::new(TraceContext {
                trace_id: trace_str.to_owned(),
                span_id: span_str.to_owned(),
                parent_span_id: parent_str.map(str::to_owned),
                request_id: req_id_str.to_owned(),
                sampled,
                tracestate,
            });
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
        let slot_opt: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
            attrs
                .iter_mut()
                .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                    k.as_str() == ATTR_TRACE_STARTED_AT_MAP_KEY
                })
                .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
        } else {
            attrs.get_mut(ATTR_TRACE_STARTED_AT_MAP_KEY)
        };
        if let Some(slot) = slot_opt {
            Self::update_started_slot(slot, value);
            return;
        }
        let _: Option<ArcAnySendSync> =
            attrs.insert(ATTR_TRACE_STARTED_AT_MAP_KEY.to_owned(), Arc::new(value));
    }

    /// Stores or updates [`TraceContext`] and optional start `Instant` in a single map pass without `format!`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Request context.
    /// - `&str` - 32-char lowercase hex trace ID.
    /// - `&str` - 16-char lowercase hex span ID.
    /// - `Option<&str>` - Optional 16-char parent span ID.
    /// - `&str` - Resolved correlation `X-Request-Id` slice.
    /// - `(bool, Option<String>)` - `(sampled, tracestate)` sampling metadata pair.
    /// - `Option<Instant>` - Optional request start timestamp to store alongside [`TraceContext`].
    #[inline]
    fn store_trace_and_started_in_place(
        ctx: &mut Context,
        trace_str: &str,
        span_str: &str,
        parent_str: Option<&str>,
        req_id_str: &str,
        sampling: (bool, Option<String>),
        started_at: Option<Instant>,
    ) {
        let (sampled, tracestate): (bool, Option<String>) = sampling;
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        let mut updated_ctx: bool = false;
        let mut started_pending: Option<Instant> = started_at;
        let mut tracestate_pending: Option<String> = tracestate;
        if !attrs.is_empty() {
            if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
                for (k, slot) in attrs.iter_mut() {
                    match k.len() {
                        len if len == ATTR_TRACE_CONTEXT_MAP_KEY.len()
                            && k.as_str() == ATTR_TRACE_CONTEXT_MAP_KEY =>
                        {
                            let ts_val: Option<String> = tracestate_pending.take();
                            Self::update_trace_slot(
                                slot, trace_str, span_str, parent_str, req_id_str, sampled, ts_val,
                            );
                            updated_ctx = true;
                        }
                        len if len == ATTR_TRACE_STARTED_AT_MAP_KEY.len()
                            && k.as_str() == ATTR_TRACE_STARTED_AT_MAP_KEY =>
                        {
                            if let Some(ts) = started_pending.take() {
                                Self::update_started_slot(slot, ts);
                            }
                        }
                        _ => {}
                    }
                }
            } else {
                if let Some(slot) = attrs.get_mut(ATTR_TRACE_CONTEXT_MAP_KEY) {
                    let ts_val: Option<String> = tracestate_pending.take();
                    Self::update_trace_slot(
                        slot, trace_str, span_str, parent_str, req_id_str, sampled, ts_val,
                    );
                    updated_ctx = true;
                }
                if let Some(ts) = started_pending
                    && let Some(slot) = attrs.get_mut(ATTR_TRACE_STARTED_AT_MAP_KEY)
                {
                    Self::update_started_slot(slot, ts);
                    started_pending = None;
                }
            }
        }
        if !updated_ctx {
            let _: Option<ArcAnySendSync> = attrs.insert(
                ATTR_TRACE_CONTEXT_MAP_KEY.to_owned(),
                Arc::new(TraceContext {
                    trace_id: trace_str.to_owned(),
                    span_id: span_str.to_owned(),
                    parent_span_id: parent_str.map(str::to_owned),
                    request_id: req_id_str.to_owned(),
                    sampled,
                    tracestate: tracestate_pending,
                }),
            );
        }
        if let Some(ts) = started_pending {
            let _: Option<ArcAnySendSync> =
                attrs.insert(ATTR_TRACE_STARTED_AT_MAP_KEY.to_owned(), Arc::new(ts));
        }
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
        let trace_str: &str = unsafe { from_utf8_unchecked(&prepared.trace_bytes) };
        let span_str: &str = unsafe { from_utf8_unchecked(&prepared.span_bytes) };
        let parent_str: Option<&str> = prepared
            .parent_bytes
            .as_ref()
            .map(|pid: &[u8; 16]| unsafe { from_utf8_unchecked(pid) });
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
        let started_at: Option<Instant> =
            if config.get_emit_server_timing() || !exporters.is_empty() {
                Some(Instant::now())
            } else {
                None
            };
        Self::store_trace_and_started_in_place(
            ctx,
            trace_str,
            span_str,
            parent_str,
            req_id_str,
            (prepared.sampled, prepared.tracestate),
            started_at,
        );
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
        let trace_str: &str = unsafe { from_utf8_unchecked(&prepared.trace_bytes) };
        let span_str: &str = unsafe { from_utf8_unchecked(&prepared.span_bytes) };
        let parent_str: Option<&str> = prepared
            .parent_bytes
            .as_ref()
            .map(|pid: &[u8; 16]| unsafe { from_utf8_unchecked(pid) });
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
            let _: Option<ArcAnySendSync> = attrs.insert(
                ATTR_TRACE_CONTEXT_MAP_KEY.to_owned(),
                Arc::new(trace_ctx.clone()),
            );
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
            let label: &str = config.get_server_timing_label();
            let label_safe: bool =
                label == DEFAULT_SERVER_TIMING_LABEL || is_wire_safe_header_value(label);
            let resp_headers_mut: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
            if label_safe {
                if let Some(timing_str) =
                    format_server_timing_stack(label, duration_us, &mut timing_buf)
                {
                    set_resp_header_reuse_trusted(resp_headers_mut, SERVER_TIMING, timing_str);
                } else {
                    let dur_ms: f64 = (duration_us as f64) / 1_000.0;
                    let header_val: String = format!("{label};dur={dur_ms:.2}");
                    set_resp_header_reuse_trusted(resp_headers_mut, SERVER_TIMING, &header_val);
                }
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
