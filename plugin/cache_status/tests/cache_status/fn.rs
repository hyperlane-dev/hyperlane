use super::*;

fn make_ctx(path: &str, status: usize) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path(path.to_owned());
    ctx.get_mut_response().set_status_code(status);
    ctx
}

fn push_resp_header(ctx: &mut Context, name: &str, val: &str) {
    ctx.get_mut_response()
        .get_mut_headers()
        .entry(name.to_owned())
        .or_default()
        .push_back(val.to_owned());
}

fn get_cache_status(ctx: &Context) -> Option<String> {
    ctx.get_response()
        .get_headers()
        .get(CACHE_STATUS_HEADER)
        .and_then(VecDeque::front)
        .cloned()
}

struct HitRoute;

impl ServerHook for HitRoute {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        CacheStatusPlugin::record_hit(ctx, Some(120));
        CacheStatusPlugin::set_key(ctx, "user:42");
        CacheStatusPlugin::set_detail(ctx, "ram-l1");
        ctx.get_mut_response()
            .set_status_code(HttpStatus::Ok.code())
            .set_body(b"ok");
        Status::Continue
    }
}

struct SendRespMiddleware;

impl ServerHook for SendRespMiddleware {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let wire: Vec<u8> = ctx.build_response();
        let _: Result<(), ResponseError> = stream.try_send(wire).await;
        Status::Continue
    }
}

fn derive_status_from_response_headers(headers: &ResponseHeaders) -> Option<CacheStatusContext> {
    inspect_response_headers_single_pass(headers, true, false).0
}

#[test]
fn simd_and_token_validators_cover_short_long_clean_and_dirty_paths() {
    assert!(!has_non_printable_ascii(b""));
    assert!(!has_non_printable_ascii(b"hyperlane"));
    assert!(!has_non_printable_ascii(
        b"hyperlane-edge-cache-node-0123456789"
    ));
    assert!(has_non_printable_ascii(b"bad\r\n"));
    assert!(has_non_printable_ascii(b"bad\x7f"));
    assert!(has_non_printable_ascii(b"bad\x80"));
    assert!(has_non_printable_ascii(
        b"0123456789abcdef\n0123456789abcdef"
    ));
    assert!(has_non_printable_ascii(
        b"0123456789abcde\n0123456789abcdef"
    ));
    assert!(has_non_printable_ascii(
        b"0123456789abcde\x7f0123456789abcdef"
    ));
    assert!(has_non_printable_ascii(
        b"0123456789abcde\xff0123456789abcdef"
    ));
    assert!(has_non_printable_ascii(b"0123456789abcdef\x00"));
    assert!(!has_control_or_whitespace_bytes(b""));
    assert!(!has_control_or_whitespace_bytes(b"/api/v1"));
    assert!(!has_control_or_whitespace_bytes(
        b"/api/v1/catalog/products/featured"
    ));
    assert!(has_control_or_whitespace_bytes(b"/bad path"));
    assert!(has_control_or_whitespace_bytes(b"/bad\x7f"));
    assert!(has_control_or_whitespace_bytes(b"/bad\x80"));
    assert!(has_control_or_whitespace_bytes(
        b"/0123456789abc /tail/segment"
    ));
    assert!(has_control_or_whitespace_bytes(
        b"/0123456789abc\x7f/tail/segment"
    ));
    assert!(has_control_or_whitespace_bytes(
        b"/0123456789abc\xfe/tail/segment"
    ));
    assert!(has_control_or_whitespace_bytes(b"/0123456789abcdef\t"));
    assert!(!needs_sf_string_escape(b""));
    assert!(!needs_sf_string_escape(b"plain-key"));
    assert!(!needs_sf_string_escape(
        b"plain-long-cache-key-0123456789-xyz"
    ));
    assert!(needs_sf_string_escape(b"bad\"quote"));
    assert!(needs_sf_string_escape(b"bad\\slash"));
    assert!(needs_sf_string_escape(b"0123456789abcde\"0123456789abcdef"));
    assert!(needs_sf_string_escape(b"0123456789abcde\\0123456789abcdef"));
    assert!(needs_sf_string_escape(b"0123456789abcdef\""));
    assert!(!is_valid_sf_token(""));
    assert!(!is_valid_sf_token("1abc"));
    assert!(!is_valid_sf_token("-abc"));
    assert!(is_valid_sf_token("hyperlane"));
    assert!(is_valid_sf_token("*edge/1:a-b_c"));
    assert!(!is_valid_sf_token("edge cache"));
    assert_eq!(compile_cache_name("hyperlane", false).unwrap(), "hyperlane");
    assert_eq!(
        compile_cache_name("hyperlane", true).unwrap(),
        "\"hyperlane\""
    );
    assert_eq!(
        compile_cache_name("Edge \"1\" \\ Main", false).unwrap(),
        "\"Edge \\\"1\\\" \\\\ Main\""
    );
    assert_eq!(
        compile_cache_name("", false),
        Err(CacheStatusConfigError::InvalidCacheName)
    );
    assert_eq!(
        compile_cache_name(&"a".repeat(MAX_CACHE_NAME_LEN + 1), false),
        Err(CacheStatusConfigError::InvalidCacheName)
    );
    assert_eq!(
        compile_cache_name("bad\nname", false),
        Err(CacheStatusConfigError::InvalidCacheName)
    );
    assert_eq!(normalize_prefix("/").unwrap(), "/");
    assert_eq!(normalize_prefix("///").unwrap(), "/");
    assert_eq!(normalize_prefix("/api/v1/").unwrap(), "/api/v1");
    assert_eq!(
        normalize_prefix(""),
        Err(CacheStatusConfigError::InvalidPrefix)
    );
    assert_eq!(
        normalize_prefix("api"),
        Err(CacheStatusConfigError::InvalidPrefix)
    );
    assert_eq!(
        normalize_prefix(&format!("/{}", "a".repeat(MAX_PREFIX_LEN))),
        Err(CacheStatusConfigError::InvalidPrefix)
    );
    assert_eq!(
        normalize_prefix("/api bad"),
        Err(CacheStatusConfigError::InvalidPrefix)
    );
    assert!(matches_segment_prefix("/anything", "/"));
    assert!(!matches_segment_prefix("relative", "/"));
    assert!(matches_segment_prefix("/api", "/api"));
    assert!(matches_segment_prefix("/api/v1", "/api"));
    assert!(!matches_segment_prefix("/apiv2", "/api"));
    assert!(!matches_segment_prefix("/other", "/api"));
    assert!(is_cacheable_status(200));
    assert!(is_cacheable_status(404));
    assert!(!is_cacheable_status(500));
}

#[test]
fn enum_display_error_config_validation_and_presets() {
    let reasons: [(CacheForwardReason, &str); 8] = [
        (CacheForwardReason::Bypass, "bypass"),
        (CacheForwardReason::Method, "method"),
        (CacheForwardReason::UriMiss, "uri-miss"),
        (CacheForwardReason::VaryMiss, "vary-miss"),
        (CacheForwardReason::Miss, "miss"),
        (CacheForwardReason::Request, "request"),
        (CacheForwardReason::Stale, "stale"),
        (CacheForwardReason::Partial, "partial"),
    ];
    for (reason, expected) in reasons {
        assert_eq!(reason.as_str(), expected);
        assert_eq!(reason.to_string(), expected);
    }
    let errors: [CacheStatusConfigError; 6] = [
        CacheStatusConfigError::InvalidCacheName,
        CacheStatusConfigError::InvalidPrefix,
        CacheStatusConfigError::InvalidKey,
        CacheStatusConfigError::InvalidDetail,
        CacheStatusConfigError::InvalidForwardStatus,
        CacheStatusConfigError::AlreadyInitialized,
    ];
    for err in errors {
        let msg: String = err.to_string();
        assert!(!msg.is_empty());
        let dyn_err: &dyn Error = &err;
        assert!(dyn_err.source().is_none());
    }
    let e_bypass: CacheStatusEngine = CacheStatusEngine::compile(CacheStatusConfig::from_preset(
        "origin",
        CacheStatusPreset::OriginBypass,
    ))
    .unwrap();
    assert_eq!(e_bypass.default_header(), "origin; fwd=bypass");
    assert!(format!("{e_bypass:?}").contains("CacheStatusEngine"));
    let e_miss: CacheStatusEngine = CacheStatusEngine::compile(CacheStatusConfig::from_preset(
        "edge",
        CacheStatusPreset::EdgeMiss,
    ))
    .unwrap();
    assert_eq!(e_miss.default_header(), "edge; fwd=uri-miss; stored");
    let e_hit: CacheStatusEngine = CacheStatusEngine::compile(CacheStatusConfig::from_preset(
        "cdn",
        CacheStatusPreset::EdgeHit,
    ))
    .unwrap();
    assert_eq!(e_hit.default_header(), "cdn; hit");
    let e_auto: CacheStatusEngine = CacheStatusEngine::compile(CacheStatusConfig::from_preset(
        "proxy",
        CacheStatusPreset::AutoDerive,
    ))
    .unwrap();
    assert_eq!(e_auto.default_header(), "proxy; fwd=miss");
    let e_valid_params: CacheStatusEngine = CacheStatusEngine::compile(
        CacheStatusConfig::new("edge").with_default_status(
            CacheStatusContext::forward(CacheForwardReason::Miss)
                .with_fwd_status(200)
                .with_key("valid-key")
                .with_detail("valid-detail"),
        ),
    )
    .unwrap();
    assert_eq!(
        e_valid_params.default_header(),
        "edge; fwd=miss; fwd-status=200; key=\"valid-key\"; detail=\"valid-detail\""
    );
    let bad_status_low: CacheStatusConfig = CacheStatusConfig::default().with_default_status(
        CacheStatusContext::forward(CacheForwardReason::Miss).with_fwd_status(99),
    );
    assert_eq!(
        CacheStatusEngine::compile(bad_status_low).unwrap_err(),
        CacheStatusConfigError::InvalidForwardStatus
    );
    let bad_status_high: CacheStatusConfig = CacheStatusConfig::default().with_default_status(
        CacheStatusContext::forward(CacheForwardReason::Miss).with_fwd_status(600),
    );
    assert_eq!(
        CacheStatusEngine::compile(bad_status_high).unwrap_err(),
        CacheStatusConfigError::InvalidForwardStatus
    );
    let bad_key_len: CacheStatusConfig = CacheStatusConfig::default()
        .with_default_status(CacheStatusContext::hit().with_key("k".repeat(MAX_PARAM_STR_LEN + 1)));
    assert_eq!(
        CacheStatusEngine::compile(bad_key_len).unwrap_err(),
        CacheStatusConfigError::InvalidKey
    );
    let bad_key_ctl: CacheStatusConfig = CacheStatusConfig::default()
        .with_default_status(CacheStatusContext::hit().with_key("k\n1"));
    assert_eq!(
        CacheStatusEngine::compile(bad_key_ctl).unwrap_err(),
        CacheStatusConfigError::InvalidKey
    );
    let bad_detail_len: CacheStatusConfig = CacheStatusConfig::default().with_default_status(
        CacheStatusContext::hit().with_detail("d".repeat(MAX_PARAM_STR_LEN + 1)),
    );
    assert_eq!(
        CacheStatusEngine::compile(bad_detail_len).unwrap_err(),
        CacheStatusConfigError::InvalidDetail
    );
    let bad_detail_ctl: CacheStatusConfig = CacheStatusConfig::default()
        .with_default_status(CacheStatusContext::hit().with_detail("d\x00x"));
    assert_eq!(
        CacheStatusEngine::compile(bad_detail_ctl).unwrap_err(),
        CacheStatusConfigError::InvalidDetail
    );
    let bad_rule_prefix: CacheStatusConfig =
        CacheStatusConfig::default().add_path_rule(CacheStatusPathRule::new("no-slash"));
    assert_eq!(
        CacheStatusEngine::compile(bad_rule_prefix).unwrap_err(),
        CacheStatusConfigError::InvalidPrefix
    );
    let bad_rule_name: CacheStatusConfig = CacheStatusConfig::default()
        .add_path_rule(CacheStatusPathRule::new("/ok").with_cache_name(""));
    assert_eq!(
        CacheStatusEngine::compile(bad_rule_name).unwrap_err(),
        CacheStatusConfigError::InvalidCacheName
    );
    let bad_rule_status: CacheStatusConfig = CacheStatusConfig::default().add_path_rule(
        CacheStatusPathRule::new("/ok")
            .with_default_status(CacheStatusContext::hit().with_key("bad\r")),
    );
    assert_eq!(
        CacheStatusEngine::compile(bad_rule_status).unwrap_err(),
        CacheStatusConfigError::InvalidKey
    );
}

#[test]
fn serializer_stack_overflow_escaping_and_runtime_sanitization() {
    let mut buf: StackCacheStatusBuf = StackCacheStatusBuf::new();
    let full: CacheStatusContext = CacheStatusContext::forward(CacheForwardReason::Stale)
        .with_fwd_status(200)
        .with_ttl(-15)
        .with_stored(true)
        .with_collapsed(true)
        .with_key("k\"1\\2")
        .with_detail("edge-reval");
    serialize_cache_status_entry("edge", &full, &mut buf);
    assert_eq!(
        buf.as_str(),
        "edge; fwd=stale; fwd-status=200; ttl=-15; stored; collapsed; key=\"k\\\"1\\\\2\"; detail=\"edge-reval\""
    );
    let mut bad_runtime: StackCacheStatusBuf = StackCacheStatusBuf::new();
    let dirty: CacheStatusContext = CacheStatusContext::forward(CacheForwardReason::Miss)
        .with_fwd_status(999)
        .with_ttl(0)
        .with_key("bad\nkey")
        .with_detail("d".repeat(MAX_PARAM_STR_LEN + 1));
    serialize_cache_status_entry("edge", &dirty, &mut bad_runtime);
    assert_eq!(bad_runtime.as_str(), "edge; fwd=miss; ttl=0");
    let mut bad_runtime2: StackCacheStatusBuf = StackCacheStatusBuf::new();
    let dirty2: CacheStatusContext = CacheStatusContext::forward(CacheForwardReason::Miss)
        .with_fwd_status(50)
        .with_key("k".repeat(MAX_PARAM_STR_LEN + 1))
        .with_detail("bad\x7fdetail");
    serialize_cache_status_entry("edge", &dirty2, &mut bad_runtime2);
    assert_eq!(bad_runtime2.as_str(), "edge; fwd=miss");
    let mut spill_buf: StackCacheStatusBuf = StackCacheStatusBuf::new();
    let long_chunk: String = "a".repeat(240);
    spill_buf.push_str(&long_chunk);
    spill_buf.push_str(&long_chunk);
    spill_buf.push_str(&long_chunk);
    spill_buf.push_str("-tail");
    assert_eq!(spill_buf.as_str().len(), 725);
    assert!(spill_buf.as_str().ends_with("-tail"));
}

#[test]
fn auto_derivation_upstream_preservation_path_rules_and_header_helpers() {
    let mut ctx_x_hit: Context = make_ctx("/a", 200);
    push_resp_header(&mut ctx_x_hit, "X-Cache", "HIT from pop1");
    push_resp_header(&mut ctx_x_hit, "Age", "30");
    push_resp_header(
        &mut ctx_x_hit,
        "Cache-Control",
        "public, s-maxage=300, max-age=60",
    );
    let d_hit: CacheStatusContext =
        derive_status_from_response_headers(ctx_x_hit.get_response().get_headers()).unwrap();
    assert!(d_hit.get_hit());
    assert_eq!(d_hit.try_get_ttl(), Some(270));
    let mut ctx_x_hit_no_cc: Context = make_ctx("/a", 200);
    push_resp_header(&mut ctx_x_hit_no_cc, X_CACHE_HEADER, "HIT");
    let d_hit2: CacheStatusContext =
        derive_status_from_response_headers(ctx_x_hit_no_cc.get_response().get_headers()).unwrap();
    assert!(d_hit2.get_hit());
    assert_eq!(d_hit2.try_get_ttl(), None);
    let mut ctx_x_miss: Context = make_ctx("/a", 200);
    push_resp_header(&mut ctx_x_miss, X_CACHE_HEADER, "MISS");
    push_resp_header(&mut ctx_x_miss, CACHE_CONTROL_HEADER, "max-age=60");
    let d_miss: CacheStatusContext =
        derive_status_from_response_headers(ctx_x_miss.get_response().get_headers()).unwrap();
    assert_eq!(d_miss.try_get_fwd(), Some(CacheForwardReason::Miss));
    assert!(d_miss.get_stored());
    let mut ctx_x_miss_nostore: Context = make_ctx("/a", 200);
    push_resp_header(&mut ctx_x_miss_nostore, X_CACHE_HEADER, "MISS");
    push_resp_header(
        &mut ctx_x_miss_nostore,
        CACHE_CONTROL_HEADER,
        "no-store, must-revalidate, max-age=60, s-maxage=-5, max-age=bad",
    );
    let d_miss2: CacheStatusContext =
        derive_status_from_response_headers(ctx_x_miss_nostore.get_response().get_headers())
            .unwrap();
    assert_eq!(d_miss2.try_get_fwd(), Some(CacheForwardReason::Miss));
    assert!(!d_miss2.get_stored());
    let mut ctx_x_miss_zero: Context = make_ctx("/a", 200);
    push_resp_header(&mut ctx_x_miss_zero, X_CACHE_HEADER, "MISS");
    push_resp_header(&mut ctx_x_miss_zero, CACHE_CONTROL_HEADER, "max-age=0");
    let d_miss3: CacheStatusContext =
        derive_status_from_response_headers(ctx_x_miss_zero.get_response().get_headers()).unwrap();
    assert!(!d_miss3.get_stored());
    let mut ctx_x_bypass: Context = make_ctx("/a", 200);
    push_resp_header(&mut ctx_x_bypass, X_CACHE_HEADER, "BYPASS");
    assert_eq!(
        derive_status_from_response_headers(ctx_x_bypass.get_response().get_headers())
            .unwrap()
            .try_get_fwd(),
        Some(CacheForwardReason::Bypass)
    );
    for stale_tok in ["STALE", "EXPIRED", "REVALIDATED"] {
        let mut ctx_s: Context = make_ctx("/a", 200);
        push_resp_header(&mut ctx_s, X_CACHE_HEADER, stale_tok);
        assert_eq!(
            derive_status_from_response_headers(ctx_s.get_response().get_headers())
                .unwrap()
                .try_get_fwd(),
            Some(CacheForwardReason::Stale)
        );
    }
    let mut ctx_age_only: Context = make_ctx("/a", 200);
    push_resp_header(&mut ctx_age_only, AGE_HEADER, "45");
    push_resp_header(
        &mut ctx_age_only,
        CACHE_CONTROL_HEADER,
        "s-maxage=bad, max-age=-1, max-age=100",
    );
    let d_age: CacheStatusContext =
        derive_status_from_response_headers(ctx_age_only.get_response().get_headers()).unwrap();
    assert!(d_age.get_hit());
    assert_eq!(d_age.try_get_ttl(), Some(55));
    let mut ctx_age_no_cc: Context = make_ctx("/a", 200);
    push_resp_header(&mut ctx_age_no_cc, AGE_HEADER, "10");
    let d_age2: CacheStatusContext =
        derive_status_from_response_headers(ctx_age_no_cc.get_response().get_headers()).unwrap();
    assert!(d_age2.get_hit());
    assert_eq!(d_age2.try_get_ttl(), None);
    let mut ctx_age_zero_nostore: Context = make_ctx("/a", 200);
    push_resp_header(&mut ctx_age_zero_nostore, X_CACHE_HEADER, "UNKNOWN");
    push_resp_header(&mut ctx_age_zero_nostore, AGE_HEADER, "0");
    push_resp_header(&mut ctx_age_zero_nostore, CACHE_CONTROL_HEADER, "no-store");
    assert_eq!(
        derive_status_from_response_headers(ctx_age_zero_nostore.get_response().get_headers())
            .unwrap()
            .try_get_fwd(),
        Some(CacheForwardReason::Bypass)
    );
    let mut ctx_neg_age: Context = make_ctx("/a", 200);
    push_resp_header(&mut ctx_neg_age, AGE_HEADER, "-3");
    assert!(
        derive_status_from_response_headers(ctx_neg_age.get_response().get_headers()).is_none()
    );
    let mut ctx_hdr: Context = make_ctx("/a", 200);
    ctx_hdr
        .get_mut_response()
        .get_mut_headers()
        .insert(CACHE_STATUS_HEADER.to_owned(), VecDeque::new());
    set_response_header_single(ctx_hdr.get_mut_response(), CACHE_STATUS_HEADER, "v1");
    assert_eq!(get_cache_status(&ctx_hdr).as_deref(), Some("v1"));
    set_response_header_single(ctx_hdr.get_mut_response(), CACHE_STATUS_HEADER, "v2");
    assert_eq!(get_cache_status(&ctx_hdr).as_deref(), Some("v2"));
    let mut ctx_ci: Context = make_ctx("/a", 200);
    push_resp_header(&mut ctx_ci, "Cache-Status", "upstream; hit");
    push_resp_header(&mut ctx_ci, "Cache-Status", "   ");
    push_resp_header(&mut ctx_ci, "Cache-Status", "mid; fwd=miss");
    push_resp_header(&mut ctx_ci, "X-Other", "val");
    let mut up_buf: StackCacheStatusBuf = StackCacheStatusBuf::new();
    assert!(write_upstream_cache_status(
        ctx_ci.get_response().get_headers(),
        &mut up_buf
    ));
    assert_eq!(up_buf.as_str(), "upstream; hit, mid; fwd=miss");
    set_response_header_single(ctx_ci.get_mut_response(), CACHE_STATUS_HEADER, "replaced");
    assert_eq!(get_cache_status(&ctx_ci).as_deref(), Some("replaced"));
    assert!(
        !ctx_ci
            .get_response()
            .get_headers()
            .contains_key("Cache-Status")
    );
}

#[test]
fn engine_full_lifecycle_fast_path_rules_telemetry_and_keepalive_reuse() {
    let cfg: CacheStatusConfig = CacheStatusConfig::new("edge-1")
        .with_default_status(CacheStatusContext::hit())
        .with_preserve_upstream(true)
        .with_only_on_cacheable_status(false)
        .with_auto_derive_from_headers(true)
        .with_quote_cache_name(false)
        .add_path_rule(CacheStatusPathRule::disabled("/internal"))
        .add_path_rule(
            CacheStatusPathRule::new("/api")
                .with_cache_name("api-cache")
                .with_default_status(CacheStatusContext::forward(CacheForwardReason::Miss))
                .with_preserve_upstream(false)
                .with_only_on_cacheable_status(true),
        )
        .add_path_rule(
            CacheStatusPathRule::new("/api/v2")
                .with_cache_name("api-v2-cache")
                .with_preserve_upstream(true),
        );
    let engine: CacheStatusEngine = CacheStatusEngine::compile(cfg).unwrap();
    let mut ctx_fast: Context = make_ctx("/static/app.js", 200);
    assert!(engine.process_request(&mut ctx_fast));
    assert!(engine.process_request(&mut ctx_fast));
    assert!(engine.apply_response(&mut ctx_fast));
    assert_eq!(get_cache_status(&ctx_fast).as_deref(), Some("edge-1; hit"));
    let mut ctx_disabled: Context = make_ctx("/internal/metrics", 200);
    assert!(!engine.apply_response(&mut ctx_disabled));
    assert!(get_cache_status(&ctx_disabled).is_none());
    let mut ctx_non_cacheable: Context = make_ctx("/api/orders", 500);
    assert!(!engine.apply_response(&mut ctx_non_cacheable));
    let mut ctx_api_replace: Context = make_ctx("/api/orders", 200);
    push_resp_header(&mut ctx_api_replace, "Cache-Status", "cdn; hit");
    assert!(engine.apply_response(&mut ctx_api_replace));
    assert_eq!(
        get_cache_status(&ctx_api_replace).as_deref(),
        Some("api-cache; fwd=miss")
    );
    let mut ctx_v2_preserve: Context = make_ctx("/api/v2/items", 200);
    push_resp_header(&mut ctx_v2_preserve, "Cache-Status", "cdn; hit");
    assert!(engine.apply_response(&mut ctx_v2_preserve));
    assert_eq!(
        get_cache_status(&ctx_v2_preserve).as_deref(),
        Some("cdn; hit, api-v2-cache; hit")
    );
    let mut ctx_auto: Context = make_ctx("/static/img.png", 200);
    push_resp_header(&mut ctx_auto, X_CACHE_HEADER, "MISS");
    assert!(engine.apply_response(&mut ctx_auto));
    assert_eq!(
        get_cache_status(&ctx_auto).as_deref(),
        Some("edge-1; fwd=miss")
    );
    let mut ctx_explicit: Context = make_ctx("/static/home", 200);
    assert!(engine.process_request(&mut ctx_explicit));
    CacheStatusPlugin::record_forward(
        &mut ctx_explicit,
        CacheForwardReason::UriMiss,
        Some(200),
        true,
    );
    CacheStatusPlugin::set_collapsed(&mut ctx_explicit, true);
    assert!(
        CacheStatusPlugin::context(&ctx_explicit)
            .unwrap()
            .get_collapsed()
    );
    assert!(engine.apply_response(&mut ctx_explicit));
    assert_eq!(
        get_cache_status(&ctx_explicit).as_deref(),
        Some("edge-1; fwd=uri-miss; fwd-status=200; stored; collapsed")
    );
    assert!(engine.process_request(&mut ctx_explicit));
    assert!(
        !CacheStatusPlugin::context(&ctx_explicit)
            .unwrap()
            .get_recorded()
    );
    let mut ctx_custom: Context = make_ctx("/static/custom", 200);
    CacheStatusPlugin::record_status(&mut ctx_custom, CacheStatusContext::hit().with_ttl(42));
    assert!(engine.apply_response(&mut ctx_custom));
    assert_eq!(
        get_cache_status(&ctx_custom).as_deref(),
        Some("edge-1; hit; ttl=42")
    );
    let mut ctx_no_auto: Context = make_ctx("/x", 200);
    push_resp_header(&mut ctx_no_auto, X_CACHE_HEADER, "HIT");
    let engine_no_auto: CacheStatusEngine = CacheStatusEngine::compile(
        CacheStatusConfig::from_preset("raw", CacheStatusPreset::OriginBypass),
    )
    .unwrap();
    assert!(engine_no_auto.apply_response(&mut ctx_no_auto));
    assert_eq!(
        get_cache_status(&ctx_no_auto).as_deref(),
        Some("raw; fwd=bypass")
    );
    let mut ctx_fwd_up: Context = make_ctx("/x", 200);
    push_resp_header(&mut ctx_fwd_up, CACHE_STATUS_HEADER, "up; hit");
    assert!(engine_no_auto.apply_response(&mut ctx_fwd_up));
    assert_eq!(
        get_cache_status(&ctx_fwd_up).as_deref(),
        Some("up; hit, raw; fwd=bypass")
    );
    let snap: CacheStatusMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_total_requests(), 4);
    assert_eq!(snap.get_headers_injected(), 6);
    assert_eq!(snap.get_fast_path_hits(), 2);
    assert_eq!(snap.get_hits_recorded(), 3);
    assert_eq!(snap.get_forwards_recorded(), 3);
    assert_eq!(snap.get_auto_derived(), 1);
    assert_eq!(snap.get_upstream_preserved(), 1);
    assert_eq!(snap.get_skipped_status(), 2);
}

#[tokio::test]
async fn global_plugin_hooks_and_real_tcp_wire_roundtrip() {
    assert!(CacheStatusPlugin::engine().is_none());
    assert_eq!(CacheStatusPlugin::metrics().get_total_requests(), 0);
    let probe_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe_addr: SocketAddr = probe_listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(probe_addr), probe_listener.accept());
    let _client_stream: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    let mut stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    let mut uninit_ctx: Context = make_ctx("/before", 200);
    assert_eq!(
        CacheStatusRequestHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        CacheStatusRequestHook::new(&mut stream, &mut uninit_ctx)
            .await
            .handle(&mut stream, &mut uninit_ctx)
            .await,
        Status::Continue
    );
    assert_eq!(
        CacheStatusResponseHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        CacheStatusResponseHook::new(&mut stream, &mut uninit_ctx)
            .await
            .handle(&mut stream, &mut uninit_ctx)
            .await,
        Status::Continue
    );
    assert!(get_cache_status(&uninit_ctx).is_none());
    let installed: CacheStatusEngine = CacheStatusPlugin::init(
        CacheStatusConfig::new("hyperlane-edge").with_quote_cache_name(true),
    )
    .unwrap();
    assert_eq!(installed.default_header(), "\"hyperlane-edge\"; fwd=miss");
    assert!(CacheStatusPlugin::engine().is_some());
    assert_eq!(
        CacheStatusPlugin::init(CacheStatusConfig::default()).unwrap_err(),
        CacheStatusConfigError::AlreadyInitialized
    );
    let mut init_ctx: Context = make_ctx("/async-hook", 200);
    assert_eq!(
        CacheStatusRequestHook::new(&mut stream, &mut init_ctx)
            .await
            .handle(&mut stream, &mut init_ctx)
            .await,
        Status::Continue
    );
    assert_eq!(
        CacheStatusResponseHook::new(&mut stream, &mut init_ctx)
            .await
            .handle(&mut stream, &mut init_ctx)
            .await,
        Status::Continue
    );
    assert_eq!(
        get_cache_status(&init_ctx).as_deref(),
        Some("\"hyperlane-edge\"; fwd=miss")
    );
    let mut sync_ctx: Context = make_ctx("/sync-hook", 200);
    assert_eq!(
        CacheStatusRequestHook::try_handle_sync(&mut stream, &mut sync_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        CacheStatusResponseHook::try_handle_sync(&mut stream, &mut sync_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        get_cache_status(&sync_ctx).as_deref(),
        Some("\"hyperlane-edge\"; fwd=miss")
    );
    let free_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr: SocketAddr = free_listener.local_addr().unwrap();
    drop(free_listener);
    let mut srv_cfg: ServerConfig = ServerConfig::default();
    srv_cfg.set_address(server_addr.to_string());
    srv_cfg.set_protocol(ServerProtocol::Http1);
    let mut server: Server = Server::default();
    server
        .server_config(srv_cfg)
        .request_middleware::<CacheStatusRequestHook>()
        .route::<HitRoute>("/cached")
        .response_middleware::<CacheStatusResponseHook>()
        .response_middleware::<SendRespMiddleware>();
    let control: ServerControlHook = server.run().await.unwrap();
    let mut tcp: TcpStream = TcpStream::connect(server_addr).await.unwrap();
    tcp.write_all(b"GET /cached HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp_bytes: Vec<u8> = Vec::new();
    let read_res: Result<io::Result<usize>, Elapsed> =
        timeout(Duration::from_secs(3), tcp.read_to_end(&mut resp_bytes)).await;
    assert!(read_res.unwrap().unwrap() > 0);
    let wire_text: String = String::from_utf8(resp_bytes).unwrap();
    let lower: String = wire_text.to_ascii_lowercase();
    assert!(lower.contains(
        "cache-status:\"hyperlane-edge\"; hit; ttl=120; key=\"user:42\"; detail=\"ram-l1\"\r\n"
    ));
    assert!(CacheStatusPlugin::metrics().get_headers_injected() >= 3);
    control.shutdown().await;
    control.wait().await;
}

#[test]
fn cache_status_large_maps_lut_and_single_pass_edges() {
    assert!(!is_cacheable_status(600));
    assert!(is_cacheable_status(200));
    assert!(!is_cacheable_status(500));

    let mut ctx: Context = Context::default();
    assert!(find_cache_status_ref(ctx.get_attributes()).is_none());
    ctx.set_attribute("pad_a", 1u8);
    assert!(find_cache_status_ref(ctx.get_attributes()).is_none());
    mutate_cache_status_slot(&mut ctx, &mut |st: &mut CacheStatusContext| {
        st.set_hit(true);
    });
    assert!(
        find_cache_status_ref(ctx.get_attributes())
            .unwrap()
            .get_hit()
    );
    let shared: ArcAnySendSync =
        Arc::clone(ctx.get_attributes().get(CACHE_STATUS_ATTR_MAP_KEY).unwrap());
    mutate_cache_status_slot(&mut ctx, &mut |st: &mut CacheStatusContext| {
        st.set_hit(false);
    });
    drop(shared);
    assert!(
        !find_cache_status_ref(ctx.get_attributes())
            .unwrap()
            .get_hit()
    );
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(CACHE_STATUS_ATTR_MAP_KEY.to_owned(), Arc::new(9u8));
    mutate_cache_status_slot(&mut ctx, &mut |st: &mut CacheStatusContext| {
        st.set_hit(true);
    });
    assert!(
        find_cache_status_ref(ctx.get_attributes())
            .unwrap()
            .get_hit()
    );
    for i in 0..6usize {
        ctx.set_attribute(format!("big_{i}"), i);
    }
    assert!(
        find_cache_status_ref(ctx.get_attributes())
            .unwrap()
            .get_hit()
    );
    mutate_cache_status_slot(&mut ctx, &mut |st: &mut CacheStatusContext| {
        st.set_hit(false);
    });
    let mut big_miss: Context = Context::default();
    for i in 0..6usize {
        big_miss.set_attribute(format!("bm_{i}"), i);
    }
    assert!(find_cache_status_ref(big_miss.get_attributes()).is_none());
    mutate_cache_status_slot(&mut big_miss, &mut |st: &mut CacheStatusContext| {
        st.set_hit(true);
    });
    assert!(
        find_cache_status_ref(big_miss.get_attributes())
            .unwrap()
            .get_hit()
    );

    let mut hdrs_nomatch: ResponseHeaders = ResponseHeaders::default();
    fn add_h(m: &mut ResponseHeaders, k: &str, v: &str) {
        let mut dq: VecDeque<String> = VecDeque::new();
        dq.push_back(v.to_owned());
        let _: Option<VecDeque<String>> = m.insert(k.to_owned(), dq);
    }
    add_h(&mut hdrs_nomatch, "xyz", "1");
    add_h(&mut hdrs_nomatch, "x-other", "2");
    add_h(&mut hdrs_nomatch, "x-twelve-len", "3");
    add_h(&mut hdrs_nomatch, "x-thirteen-13", "4");
    add_h(&mut hdrs_nomatch, "cache-status", "   ");
    assert_eq!(
        inspect_response_headers_single_pass(&hdrs_nomatch, true, true),
        (None, false)
    );

    let mut hdrs: ResponseHeaders = ResponseHeaders::default();
    assert_eq!(
        inspect_response_headers_single_pass(&hdrs, false, false),
        (None, false)
    );
    let _: Option<VecDeque<String>> = hdrs.insert("age".to_owned(), VecDeque::new());
    add_h(&mut hdrs, "Cache-Status", "\"upstream\"; hit");
    add_h(&mut hdrs, "cache-status", "\"upstream2\"; miss");
    add_h(&mut hdrs, "Age", "42");
    add_h(&mut hdrs, "X-Cache", "HIT");
    add_h(&mut hdrs, "x-cache", "MISS");
    add_h(&mut hdrs, "Cache-Control", "max-age=60");
    add_h(&mut hdrs, "cache-control", "no-store");
    assert_eq!(
        inspect_response_headers_single_pass(&hdrs, false, false),
        (None, false)
    );
    let (d1, u1): (Option<CacheStatusContext>, bool) =
        inspect_response_headers_single_pass(&hdrs, false, true);
    assert!(d1.is_none());
    assert!(u1);
    let (d2, u2): (Option<CacheStatusContext>, bool) =
        inspect_response_headers_single_pass(&hdrs, true, false);
    assert!(d2.is_some());
    assert!(!u2);
    let mut hdrs2: ResponseHeaders = ResponseHeaders::default();
    let mut dq_age: VecDeque<String> = VecDeque::new();
    dq_age.push_back("10".to_owned());
    let _: Option<VecDeque<String>> = hdrs2.insert("age".to_owned(), dq_age.clone());
    let _: Option<VecDeque<String>> = hdrs2.insert("AGE".to_owned(), dq_age);
    let (d3, _): (Option<CacheStatusContext>, bool) =
        inspect_response_headers_single_pass(&hdrs2, true, false);
    assert!(d3.is_some());
}

#[test]
fn cache_status_w15_simd_prefilter_and_large_map_edges() {
    assert!(is_valid_sf_token("A1234567890123456"));
    assert!(is_valid_sf_token("A12345678901234567890"));
    assert!(is_valid_sf_token("A12345678901234567890123456789012345"));
    assert!(!is_valid_sf_token("A123456789012345678 0"));
    assert!(!is_valid_sf_token("A123456789012345 7890"));

    assert_eq!(parse_nonneg_i64_ascii(""), None);
    assert_eq!(parse_nonneg_i64_ascii("   "), None);

    let mut stack_buf: StackCacheStatusBuf = StackCacheStatusBuf::new();
    push_u16_decimal(5, &mut stack_buf);
    push_u16_decimal(42, &mut stack_buf);
    push_u16_decimal(200, &mut stack_buf);
    assert_eq!(stack_buf.as_str(), "542200");

    let mut big_ctx: Context = Context::default();
    for i in 0..20usize {
        big_ctx.set_attribute(format!("cs-{i}"), i);
    }
    assert!(find_cache_status_ref(big_ctx.get_attributes()).is_none());
    mutate_cache_status_slot(&mut big_ctx, &mut |s: &mut CacheStatusContext| {
        let _: &mut CacheStatusContext = s.set_hit(true);
    });
    assert!(find_cache_status_ref(big_ctx.get_attributes()).is_some());
    mutate_cache_status_slot(&mut big_ctx, &mut |s: &mut CacheStatusContext| {
        let _: &mut CacheStatusContext = s.set_stored(true);
    });

    let mut sm_resp: Response = Response::default();
    let _: Option<VecDeque<String>> = sm_resp
        .get_mut_headers()
        .insert(CACHE_STATUS_HEADER.to_owned(), VecDeque::new());
    set_response_header_single(&mut sm_resp, CACHE_STATUS_HEADER, "edge; hit");
    set_response_header_single(&mut sm_resp, CACHE_STATUS_HEADER, "edge; hit");
    let mut sm_ci_resp: Response = Response::default();
    sm_ci_resp.set_header("x-twelve-len", "v");
    set_response_header_single(&mut sm_ci_resp, CACHE_STATUS_HEADER, "edge; hit");
    let mut sm_ci_resp2: Response = Response::default();
    sm_ci_resp2.set_header("Cache-Status", "old");
    set_response_header_single(&mut sm_ci_resp2, CACHE_STATUS_HEADER, "edge; hit");

    let mut big_resp: Response = Response::default();
    for i in 0..20usize {
        big_resp.set_header(format!("x-cs-{i}"), "v");
    }
    set_response_header_single(&mut big_resp, CACHE_STATUS_HEADER, "edge; hit");
    set_response_header_single(&mut big_resp, CACHE_STATUS_HEADER, "edge; hit");
    set_response_header_single(&mut big_resp, CACHE_STATUS_HEADER, "edge; fwd=miss");
    big_resp
        .get_mut_headers()
        .get_mut(CACHE_STATUS_HEADER)
        .unwrap()
        .clear();
    set_response_header_single(&mut big_resp, CACHE_STATUS_HEADER, "edge; hit");

    let mut big_ci_resp: Response = Response::default();
    for i in 0..20usize {
        big_ci_resp.set_header(format!("x-ci-{i}"), "v");
    }
    big_ci_resp.set_header("x-twelve-len", "v");
    set_response_header_single(&mut big_ci_resp, CACHE_STATUS_HEADER, "edge; hit");
    let mut big_ci_resp2: Response = Response::default();
    for i in 0..20usize {
        big_ci_resp2.set_header(format!("x-ci2-{i}"), "v");
    }
    big_ci_resp2.set_header("Cache-Status", "old");
    set_response_header_single(&mut big_ci_resp2, CACHE_STATUS_HEADER, "edge; hit");

    let root_eng: CacheStatusEngine = CacheStatusEngine::compile(
        CacheStatusConfig::new("edge")
            .add_path_rule(CacheStatusPathRule::new("/assets/static"))
            .add_path_rule(CacheStatusPathRule::new("/api"))
            .add_path_rule(CacheStatusPathRule::new("/app"))
            .add_path_rule(CacheStatusPathRule::new("/")),
    )
    .unwrap();
    let mut ctx_root: Context = Context::default();
    ctx_root.get_mut_request().set_path("/other".to_owned());
    root_eng.apply_response(&mut ctx_root);

    let non_root_eng: CacheStatusEngine = CacheStatusEngine::compile(
        CacheStatusConfig::new("edge")
            .add_path_rule(CacheStatusPathRule::new("/api"))
            .add_path_rule(CacheStatusPathRule::new("/app"))
            .add_path_rule(CacheStatusPathRule::new("/assets/static")),
    )
    .unwrap();
    let mut ctx_short: Context = Context::default();
    ctx_short.get_mut_request().set_path("/".to_owned());
    non_root_eng.apply_response(&mut ctx_short);
    let mut ctx_miss: Context = Context::default();
    ctx_miss.get_mut_request().set_path("/zzz/item".to_owned());
    non_root_eng.apply_response(&mut ctx_miss);
    let mut ctx_loop_miss: Context = Context::default();
    ctx_loop_miss
        .get_mut_request()
        .set_path("/apx/item".to_owned());
    non_root_eng.apply_response(&mut ctx_loop_miss);
}

#[test]
fn test_cache_status_r80_coverage_edges() {
    assert_eq!(path_filter_bit(b"/a", 2), usize::from(b'a'));
    let eng: CacheStatusEngine =
        CacheStatusEngine::compile(CacheStatusConfig::new("edge")).unwrap();
    let mut ctx_other_attr: Context = Context::default();
    ctx_other_attr.set_attribute("unrelated", 1usize);
    assert!(eng.process_request(&mut ctx_other_attr));
    let mut ctx_unrecorded: Context = Context::default();
    let _: Option<ArcAnySendSync> = ctx_unrecorded.get_mut_attributes().insert(
        CACHE_STATUS_ATTR_MAP_KEY.to_owned(),
        Arc::new(CacheStatusContext::default()),
    );
    assert!(eng.process_request(&mut ctx_unrecorded));

    let mut sb: StackCacheStatusBuf = StackCacheStatusBuf::new();
    for _ in 0..515usize {
        sb.push_byte(b'a');
    }
    assert_eq!(sb.as_str().len(), 515);

    let mut empty_resp: Response = Response::default();
    set_response_header_single(&mut empty_resp, CACHE_STATUS_HEADER, "edge; hit");
    let mut empty_val_sm: Response = Response::default();
    let _: Option<VecDeque<String>> = empty_val_sm
        .get_mut_headers()
        .insert(CACHE_STATUS_HEADER.to_owned(), VecDeque::new());
    set_response_header_single(&mut empty_val_sm, CACHE_STATUS_HEADER, "edge; hit");

    let one_rule_eng: CacheStatusEngine = CacheStatusEngine::compile(
        CacheStatusConfig::new("edge").add_path_rule(CacheStatusPathRule::disabled("/priv")),
    )
    .unwrap();
    let mut c_r1_hit: Context = Context::default();
    c_r1_hit.get_mut_request().set_path("/priv/x".to_owned());
    assert!(!one_rule_eng.apply_response(&mut c_r1_hit));
    let mut c_r1_miss: Context = Context::default();
    c_r1_miss.get_mut_request().set_path("/pub/x".to_owned());
    assert!(one_rule_eng.apply_response(&mut c_r1_miss));

    let mut ctx_big_req: Context = Context::default();
    for i in 0..20usize {
        ctx_big_req.set_attribute(format!("k_{i}"), i);
    }
    assert!(eng.process_request(&mut ctx_big_req));
    CacheStatusPlugin::record_hit(&mut ctx_big_req, Some(30));
    CacheStatusPlugin::record_hit(&mut ctx_big_req, Some(60));
    assert!(eng.process_request(&mut ctx_big_req));
    let shared_rec: ArcAnySendSync = Arc::new({
        let mut s: CacheStatusContext = CacheStatusContext::hit();
        s.set_recorded(true);
        s
    });
    let _keep_rec: ArcAnySendSync = Arc::clone(&shared_rec);
    let mut ctx_shared_rec: Context = Context::default();
    let _: Option<ArcAnySendSync> = ctx_shared_rec
        .get_mut_attributes()
        .insert(CACHE_STATUS_ATTR_MAP_KEY.to_owned(), shared_rec);
    assert!(eng.process_request(&mut ctx_shared_rec));
    let shared_unrec: ArcAnySendSync = Arc::new(CacheStatusContext::default());
    let _keep_unrec: ArcAnySendSync = Arc::clone(&shared_unrec);
    let mut ctx_shared_unrec: Context = Context::default();
    let _: Option<ArcAnySendSync> = ctx_shared_unrec
        .get_mut_attributes()
        .insert(CACHE_STATUS_ATTR_MAP_KEY.to_owned(), shared_unrec);
    assert!(eng.process_request(&mut ctx_shared_unrec));
    CacheStatusPlugin::record_hit(&mut ctx_shared_unrec, Some(10));
    let mut ctx_wrong_ty: Context = Context::default();
    let _: Option<ArcAnySendSync> = ctx_wrong_ty
        .get_mut_attributes()
        .insert(CACHE_STATUS_ATTR_MAP_KEY.to_owned(), Arc::new(7u64));
    assert!(eng.process_request(&mut ctx_wrong_ty));
    CacheStatusPlugin::record_hit(&mut ctx_wrong_ty, None);

    let hit_eng: CacheStatusEngine = CacheStatusEngine::compile(
        CacheStatusConfig::from_preset("edge", CacheStatusPreset::EdgeHit)
            .with_preserve_upstream(true)
            .with_auto_derive_from_headers(true),
    )
    .unwrap();
    let mut c_hit_empty: Context = Context::default();
    c_hit_empty.get_mut_response().set_status_code(200);
    assert!(hit_eng.apply_response(&mut c_hit_empty));
    let mut c_hit_other: Context = Context::default();
    c_hit_other
        .get_mut_response()
        .set_status_code(200)
        .set_header("x-seed", "1");
    assert!(hit_eng.apply_response(&mut c_hit_other));
    let mut c_up_clean: Context = Context::default();
    c_up_clean
        .get_mut_response()
        .set_status_code(200)
        .set_header(CACHE_STATUS_HEADER, "origin; hit");
    assert!(hit_eng.apply_response(&mut c_up_clean));
    let mut c_up_ws: Context = Context::default();
    c_up_ws
        .get_mut_response()
        .set_status_code(200)
        .set_header(CACHE_STATUS_HEADER, "  origin; hit  ");
    assert!(hit_eng.apply_response(&mut c_up_ws));
    let mut c_up_long: Context = Context::default();
    let long_up: String = format!("{}; hit", "o".repeat(140));
    c_up_long
        .get_mut_response()
        .set_status_code(200)
        .set_header(CACHE_STATUS_HEADER, long_up);
    assert!(hit_eng.apply_response(&mut c_up_long));
    let mut c_up_multi: Context = Context::default();
    c_up_multi.get_mut_response().set_status_code(200);
    let mut up_dq: VecDeque<String> = VecDeque::new();
    up_dq.push_back("".to_owned());
    up_dq.push_back("origin; hit".to_owned());
    let _: Option<VecDeque<String>> = c_up_multi
        .get_mut_response()
        .get_mut_headers()
        .insert(CACHE_STATUS_HEADER.to_owned(), up_dq);
    assert!(hit_eng.apply_response(&mut c_up_multi));
    let mut c_up_multi_blank: Context = Context::default();
    c_up_multi_blank.get_mut_response().set_status_code(200);
    let mut up_dq_blank: VecDeque<String> = VecDeque::new();
    up_dq_blank.push_back(" ".to_owned());
    up_dq_blank.push_back(" ".to_owned());
    let _: Option<VecDeque<String>> = c_up_multi_blank
        .get_mut_response()
        .get_mut_headers()
        .insert(CACHE_STATUS_HEADER.to_owned(), up_dq_blank);
    assert!(hit_eng.apply_response(&mut c_up_multi_blank));
    let mut c_up_ci: Context = Context::default();
    c_up_ci
        .get_mut_response()
        .set_status_code(200)
        .set_header("Cache-Status", "origin; hit");
    assert!(hit_eng.apply_response(&mut c_up_ci));
    let mut c_up_lg: Context = Context::default();
    c_up_lg
        .get_mut_response()
        .set_status_code(200)
        .set_header(CACHE_STATUS_HEADER, "origin; hit");
    c_up_lg.get_mut_response().get_mut_headers().reserve(32);
    assert!(hit_eng.apply_response(&mut c_up_lg));
    let mut c_up_empty_val: Context = Context::default();
    c_up_empty_val.get_mut_response().set_status_code(200);
    let _: Option<VecDeque<String>> = c_up_empty_val
        .get_mut_response()
        .get_mut_headers()
        .insert("x-empty".to_owned(), VecDeque::new());
    c_up_empty_val
        .get_mut_response()
        .set_header("x-3", "1")
        .set_header("x-77777", "1")
        .set_header("x-twelve-chr", "1")
        .set_header("x-thirteen-ch", "1");
    assert!(hit_eng.apply_response(&mut c_up_empty_val));

    let mut c_der_hit: Context = Context::default();
    c_der_hit
        .get_mut_response()
        .set_status_code(200)
        .set_header(X_CACHE_HEADER, "HIT")
        .set_header(AGE_HEADER, "12")
        .set_header(CACHE_CONTROL_HEADER, "public, max-age=60");
    assert!(hit_eng.apply_response(&mut c_der_hit));
    let mut c_der_up: Context = Context::default();
    c_der_up
        .get_mut_response()
        .set_status_code(200)
        .set_header(CACHE_STATUS_HEADER, "origin; hit")
        .set_header(X_CACHE_HEADER, "HIT");
    assert!(hit_eng.apply_response(&mut c_der_up));

    let mut hit_fwd_def: CacheStatusContext = CacheStatusContext::hit();
    let _: &mut CacheStatusContext = hit_fwd_def.set_fwd(Some(CacheForwardReason::Miss));
    let hit_fwd_eng: CacheStatusEngine = CacheStatusEngine::compile(
        CacheStatusConfig::new("edge")
            .with_default_status(hit_fwd_def)
            .with_preserve_upstream(true),
    )
    .unwrap();
    let mut c_hf1: Context = Context::default();
    c_hf1.get_mut_response().set_status_code(200);
    assert!(hit_fwd_eng.apply_response(&mut c_hf1));
    let mut c_hf2: Context = Context::default();
    c_hf2
        .get_mut_response()
        .set_status_code(200)
        .set_header("x-seed", "1");
    assert!(hit_fwd_eng.apply_response(&mut c_hf2));
    let mut c_hf3: Context = Context::default();
    c_hf3
        .get_mut_response()
        .set_status_code(200)
        .set_header(CACHE_STATUS_HEADER, "origin; hit");
    assert!(hit_fwd_eng.apply_response(&mut c_hf3));
    let mut c_hf4: Context = Context::default();
    c_hf4
        .get_mut_response()
        .set_status_code(200)
        .set_header(CACHE_STATUS_HEADER, " origin; hit ");
    assert!(hit_fwd_eng.apply_response(&mut c_hf4));

    let no_hit_eng: CacheStatusEngine = CacheStatusEngine::compile(
        CacheStatusConfig::new("edge")
            .with_default_status(CacheStatusContext::default())
            .with_preserve_upstream(false)
            .with_auto_derive_from_headers(false),
    )
    .unwrap();
    let mut c_nh1: Context = Context::default();
    c_nh1.get_mut_response().set_status_code(200);
    assert!(no_hit_eng.apply_response(&mut c_nh1));
    let mut c_nh2: Context = Context::default();
    c_nh2
        .get_mut_response()
        .set_status_code(200)
        .set_header("x-seed", "1");
    assert!(no_hit_eng.apply_response(&mut c_nh2));
    let mut c_nh_up: Context = Context::default();
    c_nh_up
        .get_mut_response()
        .set_status_code(200)
        .set_header(CACHE_STATUS_HEADER, "origin; hit");
    let no_hit_pres: CacheStatusEngine = CacheStatusEngine::compile(
        CacheStatusConfig::new("edge")
            .with_default_status(CacheStatusContext::default())
            .with_preserve_upstream(true),
    )
    .unwrap();
    assert!(no_hit_pres.apply_response(&mut c_nh_up));
    let mut c_nh_exp: Context = Context::default();
    c_nh_exp
        .get_mut_response()
        .set_status_code(200)
        .set_header("x-seed", "1");
    let mut exp_hf: CacheStatusContext = CacheStatusContext::hit();
    let _: &mut CacheStatusContext = exp_hf.set_fwd(Some(CacheForwardReason::Miss));
    CacheStatusPlugin::record_status(&mut c_nh_exp, exp_hf);
    assert!(no_hit_eng.apply_response(&mut c_nh_exp));
    let mut c_rec_hit_empty: Context = Context::default();
    c_rec_hit_empty.get_mut_response().set_status_code(200);
    CacheStatusPlugin::record_hit(&mut c_rec_hit_empty, Some(42));
    assert!(hit_eng.apply_response(&mut c_rec_hit_empty));

    let mut c_dup_hdrs: Context = Context::default();
    c_dup_hdrs.get_mut_response().set_status_code(200);
    let h_dup: &mut ResponseHeaders = c_dup_hdrs.get_mut_response().get_mut_headers();
    let _: Option<VecDeque<String>> =
        h_dup.insert("age".to_owned(), VecDeque::from(["10".to_owned()]));
    let _: Option<VecDeque<String>> =
        h_dup.insert("Age".to_owned(), VecDeque::from(["20".to_owned()]));
    let _: Option<VecDeque<String>> =
        h_dup.insert("x-cache".to_owned(), VecDeque::from(["HIT".to_owned()]));
    let _: Option<VecDeque<String>> =
        h_dup.insert("X-Cache".to_owned(), VecDeque::from(["MISS".to_owned()]));
    let _: Option<VecDeque<String>> = h_dup.insert(
        "cache-control".to_owned(),
        VecDeque::from(["max-age=60".to_owned()]),
    );
    let _: Option<VecDeque<String>> = h_dup.insert(
        "Cache-Control".to_owned(),
        VecDeque::from(["max-age=30".to_owned()]),
    );
    let _: Option<VecDeque<String>> = h_dup.insert(
        "cache-status".to_owned(),
        VecDeque::from(["origin; hit".to_owned()]),
    );
    let _: Option<VecDeque<String>> = h_dup.insert(
        "Cache-Status".to_owned(),
        VecDeque::from(["edge1; hit".to_owned()]),
    );
    assert!(hit_eng.apply_response(&mut c_dup_hdrs));

    let mut c_raw_ci: Context = Context::default();
    c_raw_ci.get_mut_response().set_status_code(200);
    let _: Option<VecDeque<String>> = c_raw_ci.get_mut_response().get_mut_headers().insert(
        "Cache-Status".to_owned(),
        VecDeque::from(["origin; hit".to_owned()]),
    );
    assert!(hit_eng.apply_response(&mut c_raw_ci));

    let mut c_single_blank_up: Context = Context::default();
    c_single_blank_up.get_mut_response().set_status_code(200);
    c_single_blank_up
        .get_mut_response()
        .set_header(CACHE_STATUS_HEADER, "   ");
    assert!(hit_eng.apply_response(&mut c_single_blank_up));

    let mut c_only_age: Context = Context::default();
    c_only_age
        .get_mut_response()
        .set_status_code(200)
        .set_header(AGE_HEADER, "15");
    assert!(hit_eng.apply_response(&mut c_only_age));

    let mut c_only_cc: Context = Context::default();
    c_only_cc
        .get_mut_response()
        .set_status_code(200)
        .set_header(CACHE_CONTROL_HEADER, "public, max-age=10");
    assert!(hit_eng.apply_response(&mut c_only_cc));

    let mut c_exp_with_up: Context = Context::default();
    c_exp_with_up
        .get_mut_response()
        .set_status_code(200)
        .set_header(CACHE_STATUS_HEADER, "origin; hit")
        .set_header(AGE_HEADER, "10")
        .set_header(CACHE_CONTROL_HEADER, "max-age=60");
    CacheStatusPlugin::record_hit(&mut c_exp_with_up, Some(5));
    assert!(hit_eng.apply_response(&mut c_exp_with_up));

    let mut c_fwd_only: Context = Context::default();
    c_fwd_only.get_mut_response().set_status_code(200);
    let mut fwd_ctx: CacheStatusContext = CacheStatusContext::default();
    let _: &mut CacheStatusContext = fwd_ctx.set_fwd(Some(CacheForwardReason::Miss));
    CacheStatusPlugin::record_status(&mut c_fwd_only, fwd_ctx);
    assert!(hit_eng.apply_response(&mut c_fwd_only));

    let mut c_plain_rec: Context = Context::default();
    c_plain_rec.get_mut_response().set_status_code(200);
    CacheStatusPlugin::record_status(&mut c_plain_rec, CacheStatusContext::default());
    assert!(hit_eng.apply_response(&mut c_plain_rec));
}
