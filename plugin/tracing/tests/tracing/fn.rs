use super::*;

struct MemoryExporter {
    spans: Arc<Mutex<Vec<SpanRecord>>>,
}

impl SpanExporter for MemoryExporter {
    fn export(&self, span: &SpanRecord) {
        if let Ok(mut guard) = self.spans.lock() {
            guard.push(span.clone());
        }
    }
}

#[test]
fn test_tracing_w3c_parse_propagate_and_span_export() {
    let valid_tp: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let parsed: Option<(String, String, bool)> = TraceContext::parse_traceparent(valid_tp);
    assert_eq!(
        parsed,
        Some((
            "4bf92f3577b34da6a3ce929d0e0e4736".to_owned(),
            "00f067aa0ba902b7".to_owned(),
            true
        ))
    );
    assert!(
        TraceContext::parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01")
            .is_none()
    );
    assert!(
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01")
            .is_none()
    );
    assert!(
        TraceContext::parse_traceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .is_none()
    );
    assert_eq!(
        TraceContext::parse_traceparent("00-4BF92F3577B34DA6A3CE929D0E0E4736-00F067AA0BA902B7-01"),
        Some((
            "4bf92f3577b34da6a3ce929d0e0e4736".to_owned(),
            "00f067aa0ba902b7".to_owned(),
            true
        ))
    );
    assert!(
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e473g-00f067aa0ba902b7-01")
            .is_none()
    );
    assert!(
        parse_traceparent_stack("00x4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .is_none()
    );
    assert!(
        parse_traceparent_stack("00-4bf92f3577b34da6a3ce929d0e0e4736x00f067aa0ba902b7-01")
            .is_none()
    );
    assert!(
        parse_traceparent_stack("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7x01")
            .is_none()
    );
    assert!(
        parse_traceparent_stack("gg-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .is_none()
    );
    assert!(
        parse_traceparent_stack("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .is_none()
    );
    assert!(
        parse_traceparent_stack("00-00000000000000000000000000000000-00f067aa0ba902b7-01")
            .is_none()
    );
    assert!(
        parse_traceparent_stack("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01")
            .is_none()
    );
    let spans: Arc<Mutex<Vec<SpanRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let plugin: TracingPlugin = TracingPlugin {
        config: TracingConfig::default(),
        exporters: Arc::new(vec![Arc::new(MemoryExporter {
            spans: Arc::clone(&spans),
        })]),
    };
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(Method::Get)
        .set_path("/orders".to_owned());
    ctx.get_mut_request().get_mut_headers().insert(
        HEADER_TRACEPARENT.to_owned(),
        VecDeque::from([valid_tp.to_owned()]),
    );
    let started: TraceContext = plugin.start_request(&mut ctx);
    assert_eq!(started.get_trace_id(), "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(
        started.get_parent_span_id().as_deref(),
        Some("00f067aa0ba902b7")
    );
    assert_ne!(started.get_span_id(), "00f067aa0ba902b7");
    assert_eq!(
        TracingPlugin::current(&ctx).unwrap().get_trace_id(),
        "4bf92f3577b34da6a3ce929d0e0e4736"
    );
    ctx.get_mut_response().set_status_code(200);
    plugin.finish_request(&mut ctx);
    assert!(
        ctx.get_response()
            .try_get_header_back(SERVER_TIMING)
            .is_some()
    );
    assert!(
        ctx.get_response()
            .try_get_header_back(X_REQUEST_ID)
            .is_some()
    );
    let recorded: Vec<SpanRecord> = spans.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1usize);
    assert_eq!(recorded[0].get_path(), "/orders");
    assert_eq!(recorded[0].get_status_code(), 200usize);
}

#[test]
fn test_tracing_rejects_invalid_header_values_on_response_emit() {
    let bad_ids: [&str; 5] = [
        "req\r\nX-Injected: 1",
        "req\nline",
        "req\0nul",
        "req\x0bvtab",
        "req\x7fdel",
    ];
    let mut bad_cfg: TracingConfig = TracingConfig::default();
    bad_cfg.set_server_timing_label("bad\x0blabel".to_owned());
    let plugin: TracingPlugin = TracingPlugin {
        config: bad_cfg,
        exporters: Arc::new(Vec::new()),
    };
    for bad_id in bad_ids {
        let mut ctx: Context = Context::default();
        ctx.get_mut_request()
            .set_method(Method::Get)
            .set_path("/check".to_owned());
        ctx.get_mut_request()
            .get_mut_headers()
            .insert(X_REQUEST_ID.to_owned(), VecDeque::from([bad_id.to_owned()]));
        let _: TraceContext = plugin.start_request(&mut ctx);
        assert!(
            ctx.get_response()
                .try_get_header_back(X_REQUEST_ID)
                .is_none()
        );
        plugin.finish_request(&mut ctx);
        assert!(
            ctx.get_response()
                .try_get_header_back(X_REQUEST_ID)
                .is_none()
        );
        assert!(
            ctx.get_response()
                .try_get_header_back(SERVER_TIMING)
                .is_none()
        );
    }
    let mut tab_ctx: Context = Context::default();
    tab_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/tab".to_owned());
    tab_ctx.get_mut_request().get_mut_headers().insert(
        X_REQUEST_ID.to_owned(),
        VecDeque::from(["req\tid".to_owned()]),
    );
    let ok_plugin: TracingPlugin = TracingPlugin {
        config: TracingConfig::default(),
        exporters: Arc::new(Vec::new()),
    };
    let _: TraceContext = ok_plugin.start_request(&mut tab_ctx);
    assert_eq!(
        tab_ctx
            .get_response()
            .try_get_header_back(X_REQUEST_ID)
            .as_deref(),
        Some("req\tid")
    );
}

#[test]
fn test_tracing_generators_formatters_and_attr_helpers() {
    LOCAL_TRACE_RNG.with(|c: &Cell<(u64, u64)>| c.set((0, 0)));
    let tid1: String = TraceContext::generate_trace_id();
    let tid2: String = TraceContext::generate_trace_id();
    assert_eq!(tid1.len(), 32);
    assert_ne!(tid1, tid2);
    LOCAL_TRACE_RNG.with(|c: &Cell<(u64, u64)>| c.set((0, 0)));
    let sid1: String = TraceContext::generate_span_id();
    let sid2: String = TraceContext::generate_span_id();
    assert_eq!(sid1.len(), 16);
    assert_ne!(sid1, sid2);
    LOCAL_TRACE_RNG.with(|c: &Cell<(u64, u64)>| c.set((0, 0)));
    let (tb1, sb1): ([u8; 32], [u8; 16]) = generate_trace_and_span_id_bytes();
    let (tb2, sb2): ([u8; 32], [u8; 16]) = generate_trace_and_span_id_bytes();
    assert_ne!(tb1, tb2);
    assert_ne!(sb1, sb2);
    let tp_s: String = TraceContext::format_traceparent(&tid1, &sid1, true);
    let tp_u: String = TraceContext::format_traceparent(&tid1, &sid1, false);
    assert!(tp_s.ends_with("-01"));
    assert!(tp_u.ends_with("-00"));
    assert_eq!(
        TraceContext::format_traceparent("short", &sid1, true),
        format!("00-short-{sid1}-01")
    );
    assert_eq!(
        TraceContext::format_traceparent(&tid1, "short", false),
        format!("00-{tid1}-short-00")
    );
    assert!(TraceContext::parse_traceparent("short").is_none());
    assert!(
        TraceContext::parse_traceparent("00X4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .is_none()
    );
    assert!(
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736X00f067aa0ba902b7-01")
            .is_none()
    );
    assert!(
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7X01")
            .is_none()
    );
    assert!(
        TraceContext::parse_traceparent("zz-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .is_none()
    );
    assert!(
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-zz")
            .is_none()
    );
    assert!(
        TraceContext::parse_traceparent("00-zzf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .is_none()
    );
    assert!(
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01")
            .is_none()
    );
    assert!(
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00F067AA0BA902B7-01")
            .is_some()
    );
    assert!(
        parse_traceparent_stack("00-00000000000000000000000000000000-00f067aa0ba902b7-01")
            .is_none()
    );
    assert!(
        parse_traceparent_stack("00-00000000000000000000000000000000-00F067AA0BA902B7-01")
            .is_none()
    );
    assert!(
        parse_traceparent_stack("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01")
            .is_none()
    );
    assert!(
        parse_traceparent_stack("00-4BF92F3577B34DA6A3CE929D0E0E4736-0000000000000000-01")
            .is_none()
    );
    assert!(
        parse_traceparent_stack("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .is_some()
    );
    assert!(
        !TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00")
            .unwrap()
            .2
    );
    let mut st_buf: [MaybeUninit<u8>; SERVER_TIMING_STACK_CAP] =
        [MaybeUninit::uninit(); SERVER_TIMING_STACK_CAP];
    assert_eq!(
        format_server_timing_stack("app", 1_500, &mut st_buf),
        Some("app;dur=1.50")
    );
    assert_eq!(
        format_server_timing_stack("app", 25_000, &mut st_buf),
        Some("app;dur=25.00")
    );
    assert_eq!(
        format_server_timing_stack("app", 123_000, &mut st_buf),
        Some("app;dur=123.00")
    );
    assert_eq!(
        format_server_timing_stack("app", 1_234_000, &mut st_buf),
        Some("app;dur=1234.00")
    );
    let long_label: String = "a".repeat(SERVER_TIMING_STACK_CAP);
    assert_eq!(
        format_server_timing_stack(&long_label, 1_000, &mut st_buf),
        None
    );
    let empty_hdrs: RequestHeaders = RequestHeaders::default();
    assert_eq!(extract_trace_headers(&empty_hdrs), (None, None, None));
    let mut small_hdrs: RequestHeaders = RequestHeaders::default();
    small_hdrs.insert(
        HEADER_TRACEPARENT.to_owned(),
        VecDeque::from(["tp".to_owned()]),
    );
    small_hdrs.insert(
        HEADER_TRACESTATE.to_owned(),
        VecDeque::from(["ts".to_owned()]),
    );
    small_hdrs.insert(X_REQUEST_ID.to_owned(), VecDeque::from(["rid".to_owned()]));
    small_hdrs.insert("host".to_owned(), VecDeque::from(["h".to_owned()]));
    assert_eq!(
        extract_trace_headers(&small_hdrs),
        (Some("tp"), Some("ts"), Some("rid"))
    );
    let mut small_mismatch: RequestHeaders = RequestHeaders::default();
    small_mismatch.insert("x-eleven-ch".to_owned(), VecDeque::from(["1".to_owned()]));
    small_mismatch.insert("x-ten-char".to_owned(), VecDeque::from(["2".to_owned()]));
    small_mismatch.insert("x-twelve-chr".to_owned(), VecDeque::from(["3".to_owned()]));
    assert_eq!(extract_trace_headers(&small_mismatch), (None, None, None));
    let mut cap_hdrs: RequestHeaders = RequestHeaders::default();
    cap_hdrs.reserve(16);
    cap_hdrs.insert(
        HEADER_TRACEPARENT.to_owned(),
        VecDeque::from(["tp2".to_owned()]),
    );
    cap_hdrs.insert(
        HEADER_TRACESTATE.to_owned(),
        VecDeque::from(["ts2".to_owned()]),
    );
    cap_hdrs.insert(X_REQUEST_ID.to_owned(), VecDeque::from(["rid2".to_owned()]));
    assert_eq!(
        extract_trace_headers(&cap_hdrs),
        (Some("tp2"), Some("ts2"), Some("rid2"))
    );
    let mut big_hdrs: RequestHeaders = RequestHeaders::default();
    for i in 0..5usize {
        big_hdrs.insert(format!("x-h-{i}"), VecDeque::from(["v".to_owned()]));
    }
    assert_eq!(extract_trace_headers(&big_hdrs), (None, None, None));
    let sample_tc: TraceContext = TraceContext {
        trace_id: tid1.clone(),
        span_id: sid1.clone(),
        parent_span_id: None,
        request_id: tid1.clone(),
        sampled: true,
        tracestate: None,
    };
    assert_eq!(sample_tc.to_traceparent(), tp_s);
    let empty_ctx: Context = Context::default();
    assert!(find_trace_context_ref(&empty_ctx).is_none());
    assert_eq!(find_trace_attrs(&empty_ctx, true), (None, None));
    let mut small_ctx: Context = Context::default();
    small_ctx.set_attribute("other", 1u32);
    assert!(find_trace_context_ref(&small_ctx).is_none());
    small_ctx.set_attribute(ATTR_TRACE_CONTEXT, sample_tc.clone());
    small_ctx.set_attribute(ATTR_TRACE_STARTED_AT, Instant::now());
    assert_eq!(find_trace_context_ref(&small_ctx), Some(&sample_tc));
    assert!(find_trace_attrs(&small_ctx, false).1.is_none());
    assert!(find_trace_attrs(&small_ctx, true).1.is_some());
    let mut cap_ctx: Context = Context::default();
    cap_ctx.get_mut_attributes().reserve(32);
    cap_ctx.set_attribute("k", 1u32);
    assert!(find_trace_context_ref(&cap_ctx).is_none());
    assert_eq!(find_trace_attrs(&cap_ctx, true), (None, None));
    cap_ctx.set_attribute(ATTR_TRACE_CONTEXT, sample_tc.clone());
    assert_eq!(find_trace_context_ref(&cap_ctx), Some(&sample_tc));
    assert!(find_trace_attrs(&cap_ctx, false).1.is_none());
    let mut big_ctx: Context = Context::default();
    big_ctx.set_attribute("a", 1u32);
    big_ctx.set_attribute("b", 2u32);
    big_ctx.set_attribute("c", 3u32);
    big_ctx.set_attribute("d", 4u32);
    assert!(find_trace_context_ref(&big_ctx).is_none());
    assert_eq!(find_trace_attrs(&big_ctx, true), (None, None));
    big_ctx.set_attribute(ATTR_TRACE_CONTEXT, sample_tc.clone());
    big_ctx.set_attribute(ATTR_TRACE_STARTED_AT, Instant::now());
    assert!(find_trace_attrs(&big_ctx, true).1.is_some());
    let mut dst_opt: Option<String> = None;
    reuse_opt_string(&mut dst_opt, None);
    assert!(dst_opt.is_none());
    reuse_opt_string(&mut dst_opt, Some("abc"));
    assert_eq!(dst_opt.as_deref(), Some("abc"));
    reuse_opt_string(&mut dst_opt, Some("def"));
    assert_eq!(dst_opt.as_deref(), Some("def"));
    reuse_opt_string(&mut dst_opt, None);
    assert!(dst_opt.is_none());
}

#[test]
fn test_tracing_plugin_start_finish_and_in_place_reuse() {
    let mut cfg_tp_only: TracingConfig = TracingConfig::default()
        .with_server_timing(false)
        .with_default_sampled(false);
    cfg_tp_only.set_emit_request_id(false);
    let plugin_tp_only: TracingPlugin = TracingPlugin {
        config: cfg_tp_only,
        exporters: Arc::new(Vec::new()),
    };
    assert!(!plugin_tp_only.get_config().get_emit_server_timing());
    let mut ctx_tp: Context = Context::default();
    ctx_tp.get_mut_request().get_mut_headers().insert(
        HEADER_TRACEPARENT.to_owned(),
        VecDeque::from(["00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_owned()]),
    );
    plugin_tp_only.start_request_hook(&mut ctx_tp);
    assert!(
        ctx_tp
            .get_response()
            .try_get_header_back(HEADER_TRACEPARENT)
            .is_some()
    );
    assert!(
        ctx_tp
            .get_response()
            .try_get_header_back(X_REQUEST_ID)
            .is_none()
    );
    plugin_tp_only.finish_request(&mut ctx_tp);
    ctx_tp.get_mut_response().get_mut_headers().clear();
    plugin_tp_only.finish_request(&mut ctx_tp);
    assert!(
        ctx_tp
            .get_response()
            .try_get_header_back(HEADER_TRACEPARENT)
            .is_some()
    );
    let mut cfg_req_only: TracingConfig = TracingConfig::default().with_server_timing(false);
    cfg_req_only.set_emit_traceparent(false);
    let plugin_req_only: TracingPlugin = TracingPlugin {
        config: cfg_req_only,
        exporters: Arc::new(Vec::new()),
    };
    let mut ctx_req: Context = Context::default();
    plugin_req_only.start_request_hook(&mut ctx_req);
    assert!(
        ctx_req
            .get_response()
            .try_get_header_back(X_REQUEST_ID)
            .is_some()
    );
    assert!(
        ctx_req
            .get_response()
            .try_get_header_back(HEADER_TRACEPARENT)
            .is_none()
    );
    let mut cfg_none: TracingConfig = TracingConfig::default().with_server_timing(false);
    cfg_none.set_emit_traceparent(false);
    cfg_none.set_emit_request_id(false);
    let plugin_none: TracingPlugin = TracingPlugin {
        config: cfg_none.clone(),
        exporters: Arc::new(Vec::new()),
    };
    let mut ctx_none: Context = Context::default();
    plugin_none.start_request_hook(&mut ctx_none);
    plugin_none.finish_request(&mut ctx_none);
    let spans: Arc<Mutex<Vec<SpanRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let plugin_exp_only: TracingPlugin = TracingPlugin {
        config: cfg_none,
        exporters: Arc::new(vec![Arc::new(MemoryExporter {
            spans: Arc::clone(&spans),
        })]),
    };
    let mut ctx_exp: Context = Context::default();
    plugin_exp_only.start_request_hook(&mut ctx_exp);
    plugin_exp_only.finish_request(&mut ctx_exp);
    assert_eq!(spans.lock().unwrap().len(), 1usize);
    let mut ctx_reuse: Context = Context::default();
    ctx_reuse.set_attribute("other", 1u32);
    plugin_tp_only.start_request_hook(&mut ctx_reuse);
    ctx_reuse.get_mut_request().get_mut_headers().insert(
        X_REQUEST_ID.to_owned(),
        VecDeque::from(["custom-rid".to_owned()]),
    );
    plugin_tp_only.start_request_hook(&mut ctx_reuse);
    ctx_reuse.get_mut_request().get_mut_headers().clear();
    plugin_tp_only.start_request_hook(&mut ctx_reuse);
    let pinned_tc: ArcAnySendSync = Arc::clone(
        ctx_reuse
            .get_attributes()
            .get(ATTR_TRACE_CONTEXT_MAP_KEY)
            .unwrap(),
    );
    plugin_tp_only.start_request_hook(&mut ctx_reuse);
    drop(pinned_tc);
    let _: Option<ArcAnySendSync> = ctx_reuse
        .get_mut_attributes()
        .insert(ATTR_TRACE_CONTEXT_MAP_KEY.to_owned(), Arc::new(9u32));
    plugin_tp_only.start_request_hook(&mut ctx_reuse);
    let mut ctx_sr: Context = Context::default();
    let _: TraceContext = plugin_tp_only.start_request(&mut ctx_sr);
    let _: TraceContext = plugin_tp_only.start_request(&mut ctx_sr);
    let pinned_sr_tc: ArcAnySendSync = Arc::clone(
        ctx_sr
            .get_attributes()
            .get(ATTR_TRACE_CONTEXT_MAP_KEY)
            .unwrap(),
    );
    let pinned_sr_st: ArcAnySendSync = Arc::clone(
        ctx_sr
            .get_attributes()
            .get(ATTR_TRACE_STARTED_AT_MAP_KEY)
            .unwrap(),
    );
    let _: TraceContext = plugin_tp_only.start_request(&mut ctx_sr);
    drop(pinned_sr_tc);
    drop(pinned_sr_st);
    let _: Option<ArcAnySendSync> = ctx_sr
        .get_mut_attributes()
        .insert(ATTR_TRACE_CONTEXT_MAP_KEY.to_owned(), Arc::new(5u32));
    let _: Option<ArcAnySendSync> = ctx_sr
        .get_mut_attributes()
        .insert(ATTR_TRACE_STARTED_AT_MAP_KEY.to_owned(), Arc::new(6u32));
    let _: TraceContext = plugin_tp_only.start_request(&mut ctx_sr);
    let mut ctx_sr_unrelated: Context = Context::default();
    ctx_sr_unrelated.set_attribute("u", 1u32);
    let _: TraceContext = plugin_tp_only.start_request(&mut ctx_sr_unrelated);
    let mut cap_st_ctx: Context = Context::default();
    cap_st_ctx.get_mut_attributes().reserve(32);
    cap_st_ctx.set_attribute("u", 1u32);
    let _: TraceContext = plugin_tp_only.start_request(&mut cap_st_ctx);
    let mut big_st_ctx: Context = Context::default();
    big_st_ctx.set_attribute("a", 1u32);
    big_st_ctx.set_attribute("b", 2u32);
    big_st_ctx.set_attribute("c", 3u32);
    big_st_ctx.set_attribute("d", 4u32);
    let _: TraceContext = plugin_tp_only.start_request(&mut big_st_ctx);
    let _: TraceContext = plugin_tp_only.start_request(&mut big_st_ctx);
    let pinned_big_st: ArcAnySendSync = Arc::clone(
        big_st_ctx
            .get_attributes()
            .get(ATTR_TRACE_STARTED_AT_MAP_KEY)
            .unwrap(),
    );
    let _: TraceContext = plugin_tp_only.start_request(&mut big_st_ctx);
    drop(pinned_big_st);
    let _: Option<ArcAnySendSync> = big_st_ctx
        .get_mut_attributes()
        .insert(ATTR_TRACE_STARTED_AT_MAP_KEY.to_owned(), Arc::new(11u32));
    let _: TraceContext = plugin_tp_only.start_request(&mut big_st_ctx);
    let mut timing_only_cfg: TracingConfig = TracingConfig::default();
    timing_only_cfg.set_emit_traceparent(false);
    timing_only_cfg.set_emit_request_id(false);
    let plugin_timing_only: TracingPlugin = TracingPlugin {
        config: timing_only_cfg.clone(),
        exporters: Arc::new(Vec::new()),
    };
    let mut ctx_no_tc: Context = Context::default();
    plugin_timing_only.finish_request(&mut ctx_no_tc);
    let mut ctx_t_ok: Context = Context::default();
    plugin_timing_only.start_request_hook(&mut ctx_t_ok);
    plugin_timing_only.finish_request(&mut ctx_t_ok);
    assert!(
        ctx_t_ok
            .get_response()
            .try_get_header_back(SERVER_TIMING)
            .is_some()
    );
    let mut long_timing_cfg: TracingConfig = timing_only_cfg;
    long_timing_cfg.set_server_timing_label("l".repeat(SERVER_TIMING_STACK_CAP));
    let plugin_long_timing: TracingPlugin = TracingPlugin {
        config: long_timing_cfg,
        exporters: Arc::new(Vec::new()),
    };
    let mut ctx_t_long: Context = Context::default();
    plugin_long_timing.start_request_hook(&mut ctx_t_long);
    plugin_long_timing.finish_request(&mut ctx_t_long);
    assert!(
        ctx_t_long
            .get_response()
            .try_get_header_back(SERVER_TIMING)
            .is_some()
    );
    let mut gen_no_timing_cfg: TracingConfig = TracingConfig::default().with_server_timing(false);
    gen_no_timing_cfg.set_emit_traceparent(true);
    gen_no_timing_cfg.set_emit_request_id(true);
    let plugin_gen_no_timing: TracingPlugin = TracingPlugin {
        config: gen_no_timing_cfg,
        exporters: Arc::new(Vec::new()),
    };
    let mut ctx_gen_empty: Context = Context::default();
    plugin_gen_no_timing.finish_request(&mut ctx_gen_empty);
    let mut ctx_gen_stack: Context = Context::default();
    let _: TraceContext = plugin_gen_no_timing.start_request(&mut ctx_gen_stack);
    ctx_gen_stack.get_mut_response().get_mut_headers().clear();
    plugin_gen_no_timing.finish_request(&mut ctx_gen_stack);
    assert!(
        ctx_gen_stack
            .get_response()
            .try_get_header_back(HEADER_TRACEPARENT)
            .is_some()
    );
    let mut ctx_gen_fb: Context = Context::default();
    ctx_gen_fb.set_attribute(
        ATTR_TRACE_CONTEXT,
        TraceContext {
            trace_id: "short-trace".to_owned(),
            span_id: "short-span".to_owned(),
            parent_span_id: None,
            request_id: "rid-1".to_owned(),
            sampled: true,
            tracestate: None,
        },
    );
    plugin_gen_no_timing.finish_request(&mut ctx_gen_fb);
    assert!(
        ctx_gen_fb
            .get_response()
            .try_get_header_back(HEADER_TRACEPARENT)
            .is_some()
    );
    let mut long_all_cfg: TracingConfig = TracingConfig::default();
    long_all_cfg.set_server_timing_label("x".repeat(SERVER_TIMING_STACK_CAP));
    let plugin_long_all: TracingPlugin = TracingPlugin {
        config: long_all_cfg,
        exporters: Arc::new(Vec::new()),
    };
    let mut ctx_long_all: Context = Context::default();
    let _: TraceContext = plugin_long_all.start_request(&mut ctx_long_all);
    ctx_long_all.get_mut_response().get_mut_headers().clear();
    plugin_long_all.finish_request(&mut ctx_long_all);
    assert!(
        ctx_long_all
            .get_response()
            .try_get_header_back(SERVER_TIMING)
            .is_some()
    );
}

async fn make_test_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client,
    )
}

#[tokio::test]
async fn test_tracing_hooks_uninitialized_and_initialized() {
    let (mut stream, client): (Stream, TcpStream) = make_test_stream().await;
    let mut ctx: Context = Context::default();
    assert!(TracingPlugin::get().is_none());
    assert_eq!(
        TracingRequestHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let req_uninit: TracingRequestHook = TracingRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    assert_eq!(
        TracingResponseHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let resp_uninit: TracingResponseHook = TracingResponseHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        resp_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let _: &TracingPlugin = TracingPlugin::init_default();
    let _: &TracingPlugin = TracingPlugin::init(TracingConfig::default(), Vec::new());
    assert!(TracingPlugin::get().is_some());
    let mut live_ctx: Context = Context::default();
    let req_hook: TracingRequestHook = TracingRequestHook::new(&mut stream, &mut live_ctx).await;
    assert_eq!(
        req_hook.handle(&mut stream, &mut live_ctx).await,
        Status::Continue
    );
    assert!(TracingPlugin::current(&live_ctx).is_some());
    let resp_hook: TracingResponseHook = TracingResponseHook::new(&mut stream, &mut live_ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut live_ctx).await,
        Status::Continue
    );
    assert!(
        live_ctx
            .get_response()
            .try_get_header_back(SERVER_TIMING)
            .is_some()
    );
    drop(stream);
    drop(client);
}

#[test]
fn test_tracing_long_request_id_and_large_header_and_attr_maps() {
    let plugin: TracingPlugin = TracingPlugin {
        config: TracingConfig::default(),
        exporters: Arc::new(Vec::new()),
    };
    let long_id: String = "r".repeat(REQ_ID_STACK_CAP + 16);
    let mut ctx_long_hook: Context = Context::default();
    ctx_long_hook
        .get_mut_request()
        .get_mut_headers()
        .insert(X_REQUEST_ID.to_owned(), VecDeque::from([long_id.clone()]));
    plugin.start_request_hook(&mut ctx_long_hook);
    assert_eq!(
        TracingPlugin::current(&ctx_long_hook)
            .unwrap()
            .get_request_id(),
        &long_id
    );
    let mut ctx_long_start: Context = Context::default();
    ctx_long_start
        .get_mut_request()
        .get_mut_headers()
        .insert(X_REQUEST_ID.to_owned(), VecDeque::from([long_id.clone()]));
    let tc_long: TraceContext = plugin.start_request(&mut ctx_long_start);
    assert_eq!(tc_long.get_request_id(), &long_id);

    let mut ctx_large: Context = Context::default();
    for i in 0..9usize {
        ctx_large.set_attribute(format!("k_{i}"), i);
        ctx_large
            .get_mut_response()
            .set_header(format!("X-Extra-{i}"), "v");
    }
    ctx_large
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_TRACEPARENT.to_owned(), VecDeque::new());
    plugin.start_request_hook(&mut ctx_large);
    plugin.start_request_hook(&mut ctx_large);
    plugin.finish_request(&mut ctx_large);

    let mut cfg_no_emit: TracingConfig = TracingConfig::default();
    cfg_no_emit
        .set_emit_traceparent(false)
        .set_emit_request_id(false)
        .set_emit_server_timing(true);
    let plugin_timing_only: TracingPlugin = TracingPlugin {
        config: cfg_no_emit,
        exporters: Arc::new(Vec::new()),
    };
    plugin_timing_only.finish_request(&mut ctx_large);

    let mut ctx_small_other: Context = Context::default();
    ctx_small_other
        .get_mut_response()
        .set_header("X-Other", "1");
    let (has_tp, has_req): (bool, bool) =
        check_resp_headers_present(ctx_small_other.get_response().get_headers(), false, false);
    assert!(!has_tp && !has_req);
    let (has_tp_b, has_req_b): (bool, bool) =
        check_resp_headers_present(ctx_small_other.get_response().get_headers(), false, true);
    assert!(!has_tp_b && !has_req_b);
    let mut ctx_large_resp: Context = Context::default();
    for i in 0..20usize {
        ctx_large_resp
            .get_mut_response()
            .set_header(format!("X-R-{i}"), "1");
    }
    let (h_tp2, h_req2): (bool, bool) =
        check_resp_headers_present(ctx_large_resp.get_response().get_headers(), true, true);
    assert!(!h_tp2 && !h_req2);
    let (h_tp3, h_req3): (bool, bool) =
        check_resp_headers_present(ctx_large_resp.get_response().get_headers(), false, false);
    assert!(!h_tp3 && !h_req3);

    let mut st_buf: [MaybeUninit<u8>; SERVER_TIMING_STACK_CAP] =
        [MaybeUninit::uninit(); SERVER_TIMING_STACK_CAP];
    let long_lbl: String = "l".repeat(SERVER_TIMING_STACK_CAP);
    assert!(format_server_timing_stack(&long_lbl, 500, &mut st_buf).is_none());
    assert!(format_server_timing_stack(&long_lbl, 200_000, &mut st_buf).is_none());

    assert!(is_wire_safe_header_value(
        "0123456789abcdef\t0123456789abcdef0123"
    ));
    assert!(!is_wire_safe_header_value(
        "01234\r6789abcdef0123456789abcdef0123"
    ));
    assert!(!is_wire_safe_header_value(
        "0123456789abcdef0123456789abcdef01\x7f3"
    ));
    assert!(is_wire_safe_header_value("short\tok"));
    assert!(!is_wire_safe_header_value("short\x7f"));

    let mut big_resp_h: ResponseHeaders = ResponseHeaders::default();
    big_resp_h.reserve(32);
    for i in 0..20usize {
        big_resp_h.insert(format!("x-t-{i}"), VecDeque::from(["1".to_owned()]));
    }
    big_resp_h.insert(HEADER_TRACEPARENT.to_owned(), VecDeque::new());
    set_resp_header_reuse_trusted(&mut big_resp_h, HEADER_TRACEPARENT, "tp-1");
    set_resp_header_reuse_trusted(&mut big_resp_h, HEADER_TRACEPARENT, "tp-2");

    let mut cfg_req_only: TracingConfig = TracingConfig::default();
    cfg_req_only
        .set_emit_traceparent(false)
        .set_emit_request_id(true);
    let plugin_req_only: TracingPlugin = TracingPlugin {
        config: cfg_req_only,
        exporters: Arc::new(Vec::new()),
    };
    let mut ctx_ro_mint: Context = Context::default();
    plugin_req_only.start_request_hook(&mut ctx_ro_mint);
    assert!(
        ctx_ro_mint
            .get_response()
            .try_get_header_back(X_REQUEST_ID)
            .is_some()
    );
    let mut ctx_ro_in: Context = Context::default();
    ctx_ro_in.get_mut_request().get_mut_headers().insert(
        X_REQUEST_ID.to_owned(),
        VecDeque::from(["inc-1".to_owned()]),
    );
    plugin_req_only.start_request_hook(&mut ctx_ro_in);
    assert_eq!(
        ctx_ro_in
            .get_response()
            .try_get_header_back(X_REQUEST_ID)
            .as_deref(),
        Some("inc-1")
    );

    let mut ctx_big_attr: Context = Context::default();
    for i in 0..20usize {
        ctx_big_attr.set_attribute(format!("a-{i}"), i);
    }
    plugin_req_only.start_request_hook(&mut ctx_big_attr);
    plugin_req_only.start_request_hook(&mut ctx_big_attr);
}

#[test]
fn test_tracing_r99_coverage_edges() {
    assert!(
        parse_traceparent_stack(" 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .is_some()
    );
    assert!(
        parse_traceparent_stack("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01 ")
            .is_some()
    );
    assert!(parse_traceparent_stack("").is_none());
    assert!(
        parse_traceparent_stack(" 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0")
            .is_none()
    );
    assert!(
        parse_traceparent_stack("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0 ")
            .is_none()
    );

    let mut hdrs_empty: ResponseHeaders = ResponseHeaders::default();
    set_resp_headers_pair_reuse(&mut hdrs_empty, "tp-a", "bad\r\n", false);
    assert!(hdrs_empty.contains_key(HEADER_TRACEPARENT));
    assert!(!hdrs_empty.contains_key(X_REQUEST_ID));

    let mut hdrs_small: ResponseHeaders = ResponseHeaders::default();
    hdrs_small.insert("x-other-11c".to_owned(), VecDeque::from(["0".to_owned()]));
    hdrs_small.insert("x-other-12ch".to_owned(), VecDeque::from(["0".to_owned()]));
    hdrs_small.insert(HEADER_TRACEPARENT.to_owned(), VecDeque::new());
    hdrs_small.insert(X_REQUEST_ID.to_owned(), VecDeque::new());
    set_resp_headers_pair_reuse(&mut hdrs_small, "tp-1", "req-1", true);
    set_resp_headers_pair_reuse(&mut hdrs_small, "tp-2", "req-2", false);
    set_resp_headers_pair_reuse(&mut hdrs_small, "tp-3", "bad\r\n", false);
    let mut hdrs_small_miss: ResponseHeaders = ResponseHeaders::default();
    hdrs_small_miss.insert("x-other".to_owned(), VecDeque::from(["1".to_owned()]));
    set_resp_headers_pair_reuse(&mut hdrs_small_miss, "tp-m", "bad\r\n", false);

    let mut hdrs_big: ResponseHeaders = ResponseHeaders::default();
    hdrs_big.reserve(32);
    for i in 0..20usize {
        hdrs_big.insert(format!("x-h-{i}"), VecDeque::from(["v".to_owned()]));
    }
    set_resp_headers_pair_reuse(&mut hdrs_big, "tp-b", "req-b", true);
    set_resp_headers_pair_reuse(&mut hdrs_big, "tp-b2", "bad\r\n", false);

    set_resp_header_reuse(&mut hdrs_small, "x-unsafe", "bad\r\n");
    assert!(!hdrs_small.contains_key("x-unsafe"));

    let mut cfg_no_timing: TracingConfig = TracingConfig::default();
    cfg_no_timing.set_emit_server_timing(false);
    let plugin_no_timing: TracingPlugin = TracingPlugin {
        config: cfg_no_timing,
        exporters: Arc::new(Vec::new()),
    };
    let plugin_default: TracingPlugin = TracingPlugin {
        config: TracingConfig::default(),
        exporters: Arc::new(Vec::new()),
    };

    let mut ctx_put_small: Context = Context::default();
    let _: TraceContext = plugin_default.start_request(&mut ctx_put_small);
    let held_ts: ArcAnySendSync = Arc::clone(
        ctx_put_small
            .get_attributes()
            .get(ATTR_TRACE_STARTED_AT_MAP_KEY)
            .unwrap(),
    );
    let _: TraceContext = plugin_default.start_request(&mut ctx_put_small);
    drop(held_ts);

    let mut ctx_put_big: Context = Context::default();
    for i in 0..20usize {
        ctx_put_big.set_attribute(format!("pb-{i}"), i);
    }
    let _: TraceContext = plugin_default.start_request(&mut ctx_put_big);
    let _: TraceContext = plugin_default.start_request(&mut ctx_put_big);

    let mut ctx_store_small: Context = Context::default();
    let sl_ctx_key: String = "z".repeat(ATTR_TRACE_CONTEXT_MAP_KEY.len());
    let sl_ts_key: String = "z".repeat(ATTR_TRACE_STARTED_AT_MAP_KEY.len());
    ctx_store_small
        .get_mut_attributes()
        .insert(sl_ctx_key, Arc::new(1u8));
    ctx_store_small
        .get_mut_attributes()
        .insert(sl_ts_key, Arc::new(1u8));
    plugin_default.start_request_hook(&mut ctx_store_small);
    let held_tc: ArcAnySendSync = Arc::clone(
        ctx_store_small
            .get_attributes()
            .get(ATTR_TRACE_CONTEXT_MAP_KEY)
            .unwrap(),
    );
    let held_st: ArcAnySendSync = Arc::clone(
        ctx_store_small
            .get_attributes()
            .get(ATTR_TRACE_STARTED_AT_MAP_KEY)
            .unwrap(),
    );
    plugin_default.start_request_hook(&mut ctx_store_small);
    drop(held_tc);
    drop(held_st);
    plugin_no_timing.start_request_hook(&mut ctx_store_small);

    let mut ctx_store_big: Context = Context::default();
    for i in 0..20usize {
        ctx_store_big.set_attribute(format!("sb-{i}"), i);
    }
    plugin_default.start_request_hook(&mut ctx_store_big);
    plugin_default.start_request_hook(&mut ctx_store_big);
    plugin_no_timing.start_request_hook(&mut ctx_store_big);

    let mut cfg_bad_lbl: TracingConfig = TracingConfig::default();
    cfg_bad_lbl
        .set_emit_traceparent(false)
        .set_emit_request_id(false)
        .set_emit_server_timing(true)
        .set_server_timing_label("bad\r\n".to_owned());
    let plugin_bad_lbl: TracingPlugin = TracingPlugin {
        config: cfg_bad_lbl,
        exporters: Arc::new(Vec::new()),
    };
    let mut ctx_bad_lbl: Context = Context::default();
    plugin_bad_lbl.start_request_hook(&mut ctx_bad_lbl);
    plugin_bad_lbl.finish_request(&mut ctx_bad_lbl);
    assert!(
        ctx_bad_lbl
            .get_response()
            .try_get_header_back(SERVER_TIMING)
            .is_none()
    );
}
