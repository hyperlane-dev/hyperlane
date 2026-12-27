use super::*;

async fn make_dummy_stream() -> Stream {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let _accepted: (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    Stream::new(client, RequestConfig::default(), false)
}

fn make_context(path: &str, status: usize) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path(path.to_owned());
    ctx.get_mut_response().set_status_code(status);
    ctx
}

fn push_req_header(ctx: &mut Context, name: &str, value: &str) {
    ctx.get_mut_request()
        .get_mut_headers()
        .entry(name.to_owned())
        .or_default()
        .push_back(value.to_owned());
}

fn first_header(ctx: &Context, name: &str) -> Option<String> {
    ctx.get_response()
        .get_headers()
        .iter()
        .find(|(k, _): &(&String, &VecDeque<String>)| k.eq_ignore_ascii_case(name))
        .and_then(|(_, vals): (&String, &VecDeque<String>)| vals.front().cloned())
}

#[test]
fn presets_and_policy_compilation_match_spec() {
    let priv_cfg: SurrogateControlConfig =
        SurrogateControlConfig::from_preset(SurrogatePreset::Private);
    let priv_engine: SurrogateControlEngine = priv_cfg.build().unwrap();
    assert_eq!(priv_engine.default_surrogate_control(), Some("no-store"));
    assert_eq!(priv_engine.default_surrogate_key(), None);
    let mut priv_ctx: Context = make_context("/account", 200);
    assert!(priv_engine.apply_response(&mut priv_ctx));
    assert_eq!(
        first_header(&priv_ctx, SURROGATE_CONTROL_HEADER).as_deref(),
        Some("no-store")
    );
    assert_eq!(
        first_header(&priv_ctx, CACHE_CONTROL_HEADER).as_deref(),
        Some("private, no-store")
    );
    assert_eq!(first_header(&priv_ctx, CDN_CACHE_CONTROL_HEADER), None);

    let edge_cfg: SurrogateControlConfig = SurrogateControlConfig::default();
    let edge_engine: SurrogateControlEngine = edge_cfg.build().unwrap();
    assert_eq!(
        edge_engine.default_surrogate_control(),
        Some("max-age=3600")
    );
    let mut edge_ctx: Context = make_context("/", 200);
    assert!(edge_engine.apply_response(&mut edge_ctx));
    assert_eq!(
        first_header(&edge_ctx, SURROGATE_CONTROL_HEADER).as_deref(),
        Some("max-age=3600")
    );
    assert_eq!(
        first_header(&edge_ctx, CACHE_CONTROL_HEADER).as_deref(),
        Some("no-cache")
    );

    let stale_cfg: SurrogateControlConfig =
        SurrogateControlConfig::from_preset(SurrogatePreset::StaleEdge);
    let stale_engine: SurrogateControlEngine = stale_cfg.build().unwrap();
    assert_eq!(
        stale_engine.default_surrogate_control(),
        Some("max-age=300, stale-while-revalidate=60, stale-if-error=86400")
    );
    let mut stale_ctx: Context = make_context("/news", 200);
    assert!(stale_engine.apply_response(&mut stale_ctx));
    assert_eq!(
        first_header(&stale_ctx, CACHE_CONTROL_HEADER).as_deref(),
        Some("max-age=60")
    );

    let no_store_cfg: SurrogateControlConfig =
        SurrogateControlConfig::from_preset(SurrogatePreset::NoStore);
    let no_store_engine: SurrogateControlEngine = no_store_cfg.build().unwrap();
    let mut ns_ctx: Context = make_context("/secret", 200);
    assert!(no_store_engine.apply_response(&mut ns_ctx));
    assert_eq!(
        first_header(&ns_ctx, SURROGATE_CONTROL_HEADER).as_deref(),
        Some("no-store")
    );
    assert_eq!(
        first_header(&ns_ctx, CDN_CACHE_CONTROL_HEADER).as_deref(),
        Some("no-store")
    );
    assert_eq!(
        first_header(&ns_ctx, CACHE_CONTROL_HEADER).as_deref(),
        Some("no-store")
    );

    let full_policy: SurrogatePolicy = SurrogatePolicy::default()
        .with_max_age_secs(120)
        .with_stale_while_revalidate_secs(30)
        .with_stale_if_error_secs(600)
        .with_no_store_remote(true)
        .with_content_capability(CAPABILITY_ESI_1_0)
        .with_content_capability(CAPABILITY_ESI_1_0)
        .with_content_capability(CAPABILITY_SURROGATE_1_0);
    let custom_engine: SurrogateControlEngine = SurrogateControlConfig::default()
        .with_default_policy(full_policy)
        .without_browser_cache_control()
        .build()
        .unwrap();
    assert_eq!(
        custom_engine.default_surrogate_control(),
        Some(
            "max-age=120, no-store-remote, stale-while-revalidate=30, stale-if-error=600, content=\"ESI/1.0 Surrogate/1.0\""
        )
    );
    let no_store_override: SurrogatePolicy = SurrogatePolicy::default()
        .with_max_age_secs(60)
        .with_no_store(true);
    let ns_engine: SurrogateControlEngine = SurrogateControlConfig::default()
        .with_default_policy(no_store_override)
        .build()
        .unwrap();
    assert_eq!(ns_engine.default_surrogate_control(), Some("no-store"));

    let empty_engine: SurrogateControlEngine = SurrogateControlConfig::default()
        .with_default_policy(SurrogatePolicy::default())
        .without_browser_cache_control()
        .build()
        .unwrap();
    assert_eq!(empty_engine.default_surrogate_control(), None);
    let mut empty_ctx: Context = make_context("/empty", 200);
    assert!(!empty_engine.apply_response(&mut empty_ctx));
    let dbg_str: String = format!("{empty_engine:?}");
    assert!(dbg_str.contains("SurrogateControlEngine"));
}

#[test]
fn simd_sanitization_and_config_validation_cover_all_error_paths() {
    let long_clean: String = "a".repeat(48);
    assert!(!has_control_or_whitespace_bytes(long_clean.as_bytes()));
    assert!(!has_control_bytes(long_clean.as_bytes()));

    let mut long_with_space: Vec<u8> = vec![b'a'; 32];
    long_with_space[17] = b' ';
    assert!(has_control_or_whitespace_bytes(&long_with_space));
    assert!(!has_control_bytes(&long_with_space));

    let mut long_with_del: Vec<u8> = vec![b'a'; 32];
    long_with_del[5] = 0x7F;
    assert!(has_control_or_whitespace_bytes(&long_with_del));
    assert!(has_control_bytes(&long_with_del));

    let mut long_with_lf_tail: Vec<u8> = vec![b'a'; 20];
    long_with_lf_tail[19] = b'\n';
    assert!(has_control_or_whitespace_bytes(&long_with_lf_tail));
    assert!(has_control_bytes(&long_with_lf_tail));

    let short_del: &[u8] = b"abc\x7f";
    assert!(has_control_or_whitespace_bytes(short_del));
    assert!(has_control_bytes(short_del));

    assert!(!is_valid_surrogate_key(""));
    assert!(!is_valid_surrogate_key(
        &"k".repeat(MAX_SURROGATE_KEY_LEN + 1)
    ));
    assert!(!is_valid_surrogate_key("bad key"));
    assert!(!is_valid_surrogate_key("bad,key"));
    assert!(!is_valid_surrogate_key("bad\"key"));
    assert!(!is_valid_surrogate_key("bad\\key"));
    assert!(!is_valid_surrogate_key("bad\u{00e9}"));
    assert!(is_valid_surrogate_key("product-42_v1.0:us"));

    assert!(!is_valid_capability_token(""));
    assert!(!is_valid_capability_token(
        &"c".repeat(MAX_CAPABILITY_TOKEN_LEN + 1)
    ));
    assert!(!is_valid_capability_token("ESI 1.0"));
    assert!(!is_valid_capability_token("ESI\"1.0"));
    assert!(!is_valid_capability_token("ESI\\1.0"));
    assert!(!is_valid_capability_token("ESI\u{00e9}"));
    assert!(is_valid_capability_token("ESI/1.0"));

    let bad_prefix_empty: Result<SurrogateControlEngine, SurrogateConfigError> =
        SurrogateControlConfig::default()
            .with_path_rule(SurrogatePathRule::from_prefix(
                "",
                SurrogatePolicy::default(),
            ))
            .build();
    assert_eq!(
        bad_prefix_empty.unwrap_err(),
        SurrogateConfigError::InvalidPrefix
    );

    let bad_prefix_no_slash: Result<SurrogateControlEngine, SurrogateConfigError> =
        SurrogateControlConfig::default()
            .with_path_rule(SurrogatePathRule::from_prefix(
                "api",
                SurrogatePolicy::default(),
            ))
            .build();
    assert_eq!(
        bad_prefix_no_slash.unwrap_err(),
        SurrogateConfigError::InvalidPrefix
    );

    let bad_prefix_long: Result<SurrogateControlEngine, SurrogateConfigError> =
        SurrogateControlConfig::default()
            .with_path_rule(SurrogatePathRule::from_prefix(
                format!("/{}", "a".repeat(MAX_PREFIX_LEN)),
                SurrogatePolicy::default(),
            ))
            .build();
    assert_eq!(
        bad_prefix_long.unwrap_err(),
        SurrogateConfigError::InvalidPrefix
    );

    let bad_prefix_ws: Result<SurrogateControlEngine, SurrogateConfigError> =
        SurrogateControlConfig::default()
            .with_path_rule(SurrogatePathRule::from_prefix(
                "/api v1",
                SurrogatePolicy::default(),
            ))
            .build();
    assert_eq!(
        bad_prefix_ws.unwrap_err(),
        SurrogateConfigError::InvalidPrefix
    );

    let bad_key_small: Result<SurrogateControlEngine, SurrogateConfigError> =
        SurrogateControlConfig::default()
            .with_surrogate_key("bad,tag")
            .build();
    assert_eq!(
        bad_key_small.unwrap_err(),
        SurrogateConfigError::InvalidSurrogateKey
    );

    let mut large_bad_keys: Vec<String> = (0..10).map(|i: usize| format!("k{i}")).collect();
    large_bad_keys.push("bad\r\ntag".to_owned());
    let bad_key_large: Result<SurrogateControlEngine, SurrogateConfigError> =
        SurrogateControlConfig::default()
            .with_surrogate_keys(large_bad_keys)
            .build();
    assert_eq!(
        bad_key_large.unwrap_err(),
        SurrogateConfigError::InvalidSurrogateKey
    );

    let huge_keys: Vec<String> = (0..200).map(|i: usize| format!("{:0100}", i)).collect();
    let too_many_keys: Result<SurrogateControlEngine, SurrogateConfigError> =
        SurrogateControlConfig::default()
            .with_surrogate_keys(huge_keys)
            .build();
    assert_eq!(
        too_many_keys.unwrap_err(),
        SurrogateConfigError::InvalidSurrogateKey
    );

    let bad_cap: Result<SurrogateControlEngine, SurrogateConfigError> =
        SurrogateControlConfig::default()
            .with_default_policy(SurrogatePolicy::default().with_content_capability("bad\"cap"))
            .build();
    assert_eq!(
        bad_cap.unwrap_err(),
        SurrogateConfigError::InvalidCapabilityToken
    );

    let bad_cdn_empty: Result<SurrogateControlEngine, SurrogateConfigError> =
        SurrogateControlConfig::default()
            .with_cdn_cache_control("   ")
            .build();
    assert_eq!(
        bad_cdn_empty.unwrap_err(),
        SurrogateConfigError::InvalidHeaderValue
    );

    let bad_cdn_crlf: Result<SurrogateControlEngine, SurrogateConfigError> =
        SurrogateControlConfig::default()
            .with_cdn_cache_control("max-age=60\r\nX-Evil: 1")
            .build();
    assert_eq!(
        bad_cdn_crlf.unwrap_err(),
        SurrogateConfigError::InvalidHeaderValue
    );

    let bad_browser_long: Result<SurrogateControlEngine, SurrogateConfigError> =
        SurrogateControlConfig::default()
            .with_browser_cache_control("a".repeat(MAX_HEADER_VALUE_LEN + 1))
            .build();
    assert_eq!(
        bad_browser_long.unwrap_err(),
        SurrogateConfigError::InvalidHeaderValue
    );

    let bad_rule_policy: Result<SurrogateControlEngine, SurrogateConfigError> =
        SurrogateControlConfig::default()
            .with_path_rule(SurrogatePathRule::from_prefix(
                "/bad",
                SurrogatePolicy::default().with_content_capability("bad cap"),
            ))
            .build();
    assert_eq!(
        bad_rule_policy.unwrap_err(),
        SurrogateConfigError::InvalidCapabilityToken
    );

    let errors: [SurrogateConfigError; 5] = [
        SurrogateConfigError::InvalidPrefix,
        SurrogateConfigError::InvalidSurrogateKey,
        SurrogateConfigError::InvalidCapabilityToken,
        SurrogateConfigError::InvalidHeaderValue,
        SurrogateConfigError::AlreadyInitialized,
    ];
    for err in errors {
        let msg: String = err.to_string();
        assert!(!msg.is_empty());
        let dyn_err: &dyn Error = &err;
        assert!(dyn_err.source().is_none());
    }
}

#[test]
fn surrogate_capability_parsing_handles_valid_malformed_and_bounded_inputs() {
    let engine: SurrogateControlEngine = SurrogateControlConfig::default().build().unwrap();

    let mut ctx: Context = make_context("/page", 200);
    push_req_header(
        &mut ctx,
        SURROGATE_CAPABILITY_HEADER,
        "cdn=\"Surrogate/1.0 ESI/1.0\", , edge2=\"Surrogate/1.0 custom-tok bad\\\"tok\"",
    );
    assert!(engine.process_request(&mut ctx));
    let caps: SurrogateCapabilities = SurrogateControlPlugin::capabilities(&ctx).unwrap();
    assert!(caps.get_supports_surrogate_1_0());
    assert!(caps.get_supports_esi());
    assert!(caps.has_token("esi/1.0"));
    assert!(caps.has_token("CUSTOM-TOK"));
    assert!(!caps.has_token("missing/1.0"));
    assert!(caps.has_device("CDN"));
    assert!(caps.has_device("edge2"));
    assert!(!caps.has_device("edge99"));
    assert_eq!(caps.get_entries().len(), 2);

    let mut ctx_no_hdr: Context = make_context("/page", 200);
    assert!(!engine.process_request(&mut ctx_no_hdr));
    assert!(SurrogateControlPlugin::capabilities(&ctx_no_hdr).is_none());

    let mut ctx_bad: Context = make_context("/page", 200);
    push_req_header(
        &mut ctx_bad,
        SURROGATE_CAPABILITY_HEADER,
        "noequals, =\"Surrogate/1.0\", bad\"dev=\"Surrogate/1.0\", edge=unquoted, edge2=\"\"",
    );
    assert!(!engine.process_request(&mut ctx_bad));

    let mut ctx_ctl: Context = make_context("/page", 200);
    push_req_header(
        &mut ctx_ctl,
        SURROGATE_CAPABILITY_HEADER,
        "cdn=\"Surrogate/1.0\"\r\n",
    );
    assert!(!engine.process_request(&mut ctx_ctl));

    let mut many_entries: String = String::new();
    for i in 0..40usize {
        if i > 0 {
            many_entries.push_str(", ");
        }
        many_entries.push_str(&format!("d{i}=\"Surrogate/1.0\""));
    }
    let mut ctx_many: Context = make_context("/page", 200);
    push_req_header(&mut ctx_many, SURROGATE_CAPABILITY_HEADER, &many_entries);
    push_req_header(
        &mut ctx_many,
        SURROGATE_CAPABILITY_HEADER,
        "extra=\"ESI/1.0\"",
    );
    assert!(engine.process_request(&mut ctx_many));
    let many_caps: SurrogateCapabilities = SurrogateControlPlugin::capabilities(&ctx_many).unwrap();
    assert_eq!(many_caps.get_entries().len(), MAX_CAPABILITY_ENTRIES);

    let oversized: String = format!(
        "cdn=\"Surrogate/1.0\", {}",
        "a".repeat(MAX_CAPABILITY_HEADER_LEN + 64)
    );
    let mut ctx_over: Context = make_context("/page", 200);
    push_req_header(&mut ctx_over, SURROGATE_CAPABILITY_HEADER, &oversized);
    assert!(engine.process_request(&mut ctx_over));

    let disabled_engine: SurrogateControlEngine = SurrogateControlConfig::default()
        .with_parse_surrogate_capability(false)
        .build()
        .unwrap();
    let mut ctx_dis: Context = make_context("/page", 200);
    push_req_header(
        &mut ctx_dis,
        SURROGATE_CAPABILITY_HEADER,
        "cdn=\"Surrogate/1.0\"",
    );
    assert!(!disabled_engine.process_request(&mut ctx_dis));

    let snap: SurrogateMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_total_requests(), 6);
    assert_eq!(snap.get_capability_parsed(), 3);
}

#[test]
fn longest_prefix_rules_keys_cache_tag_dynamic_keys_and_status_filtering() {
    let many_default_keys: Vec<String> = vec![
        "site".to_owned(),
        "global".to_owned(),
        "site".to_owned(),
        "k3".to_owned(),
        "k4".to_owned(),
        "k5".to_owned(),
        "k6".to_owned(),
        "k7".to_owned(),
        "k8".to_owned(),
        "k9".to_owned(),
    ];
    let engine: SurrogateControlEngine = SurrogateControlConfig::default()
        .with_surrogate_keys(many_default_keys)
        .with_cdn_cache_control("max-age=1800")
        .with_emit_cache_tag(true)
        .with_path_rule(
            SurrogatePathRule::from_prefix(
                "/api/",
                SurrogatePolicy::default().with_max_age_secs(60),
            )
            .with_surrogate_key("api")
            .with_surrogate_key("api")
            .with_cdn_cache_control("max-age=60")
            .with_browser_cache_control("max-age=10"),
        )
        .with_path_rule(
            SurrogatePathRule::from_prefix(
                "/api/catalog",
                SurrogatePolicy::default()
                    .with_max_age_secs(600)
                    .with_stale_while_revalidate_secs(120),
            )
            .with_surrogate_keys(vec!["catalog".to_owned(), "products".to_owned()])
            .with_browser_cache_control("max-age=30"),
        )
        .with_path_rule(
            SurrogatePathRule::from_prefix("/", SurrogatePolicy::default().with_max_age_secs(3600))
                .with_surrogate_key("root"),
        )
        .build()
        .unwrap();

    assert_eq!(
        engine.default_surrogate_key(),
        Some("site global k3 k4 k5 k6 k7 k8 k9")
    );

    let mut ctx_cat: Context = make_context("/api/catalog/item-1", 200);
    assert!(engine.apply_response(&mut ctx_cat));
    assert_eq!(
        first_header(&ctx_cat, SURROGATE_CONTROL_HEADER).as_deref(),
        Some("max-age=600, stale-while-revalidate=120")
    );
    assert_eq!(
        first_header(&ctx_cat, SURROGATE_KEY_HEADER).as_deref(),
        Some("catalog products")
    );
    assert_eq!(
        first_header(&ctx_cat, CACHE_TAG_HEADER).as_deref(),
        Some("catalog,products")
    );
    assert_eq!(
        first_header(&ctx_cat, CACHE_CONTROL_HEADER).as_deref(),
        Some("max-age=30")
    );

    let mut ctx_api_exact: Context = make_context("/api", 200);
    assert!(engine.apply_response(&mut ctx_api_exact));
    assert_eq!(
        first_header(&ctx_api_exact, SURROGATE_KEY_HEADER).as_deref(),
        Some("api")
    );
    assert_eq!(
        first_header(&ctx_api_exact, CDN_CACHE_CONTROL_HEADER).as_deref(),
        Some("max-age=60")
    );

    let mut ctx_boundary: Context = make_context("/api2/other", 200);
    assert!(engine.apply_response(&mut ctx_boundary));
    assert_eq!(
        first_header(&ctx_boundary, SURROGATE_KEY_HEADER).as_deref(),
        Some("root")
    );

    let mut ctx_long_miss: Context = make_context("/other/long/unmatched/path", 200);
    assert!(engine.apply_response(&mut ctx_long_miss));
    assert_eq!(
        first_header(&ctx_long_miss, SURROGATE_KEY_HEADER).as_deref(),
        Some("root")
    );

    let mut ctx_dyn: Context = make_context("/api/catalog", 200);
    SurrogateControlPlugin::add_keys(&mut ctx_dyn, &[]);
    SurrogateControlPlugin::add_keys(&mut ctx_dyn, &["catalog", "item-99", "bad key"]);
    SurrogateControlPlugin::add_keys(&mut ctx_dyn, &["vendor-7"]);
    assert!(engine.apply_response(&mut ctx_dyn));
    assert_eq!(
        first_header(&ctx_dyn, SURROGATE_KEY_HEADER).as_deref(),
        Some("catalog products item-99 vendor-7")
    );
    assert_eq!(
        first_header(&ctx_dyn, CACHE_TAG_HEADER).as_deref(),
        Some("catalog,products,item-99,vendor-7")
    );

    let mut ctx_non_cacheable: Context = make_context("/api/catalog", 500);
    assert!(!engine.apply_response(&mut ctx_non_cacheable));
    assert_eq!(
        first_header(&ctx_non_cacheable, SURROGATE_CONTROL_HEADER),
        None
    );

    let mut ctx_404: Context = make_context("/api/catalog", 404);
    assert!(engine.apply_response(&mut ctx_404));

    let snap: SurrogateMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_surrogate_control_injected(), 6);
    assert_eq!(snap.get_surrogate_key_injected(), 6);
    assert_eq!(snap.get_cdn_cache_control_injected(), 1);
    assert_eq!(snap.get_browser_cache_control_injected(), 4);
    assert_eq!(snap.get_skipped_status(), 1);

    let no_tag_engine: SurrogateControlEngine = SurrogateControlConfig::default()
        .with_only_cacheable_status(false)
        .without_browser_cache_control()
        .build()
        .unwrap();
    let mut ctx_dyn_only: Context = make_context("/dyn", 503);
    SurrogateControlPlugin::add_keys(&mut ctx_dyn_only, &["only-dyn"]);
    assert!(no_tag_engine.apply_response(&mut ctx_dyn_only));
    assert_eq!(
        first_header(&ctx_dyn_only, SURROGATE_KEY_HEADER).as_deref(),
        Some("only-dyn")
    );
    assert_eq!(first_header(&ctx_dyn_only, CACHE_TAG_HEADER), None);

    let mut ctx_dyn_invalid: Context = make_context("/dyn2", 200);
    SurrogateControlPlugin::add_keys(&mut ctx_dyn_invalid, &["bad,key"]);
    assert!(no_tag_engine.apply_response(&mut ctx_dyn_invalid));
    assert_eq!(first_header(&ctx_dyn_invalid, SURROGATE_KEY_HEADER), None);

    let mut ctx_dyn_overflow: Context = make_context("/dyn3", 200);
    let big_tag: String = "x".repeat(100);
    let mut overflow_list: Vec<String> = Vec::with_capacity(200);
    for i in 0..200usize {
        overflow_list.push(format!("{big_tag}-{i}"));
    }
    ctx_dyn_overflow.set_attribute(SURROGATE_DYNAMIC_KEYS_ATTR, overflow_list);
    assert!(no_tag_engine.apply_response(&mut ctx_dyn_overflow));
    let joined: String = first_header(&ctx_dyn_overflow, SURROGATE_KEY_HEADER).unwrap();
    assert!(joined.len() <= MAX_SURROGATE_KEYS_HEADER_LEN);
}

#[test]
fn skip_if_present_and_strip_downstream_headers_behave_accurately() {
    let skip_engine: SurrogateControlEngine = SurrogateControlConfig::default()
        .with_skip_if_present(true)
        .without_browser_cache_control()
        .with_surrogate_key("default-key")
        .build()
        .unwrap();

    let mut ctx_existing: Context = make_context("/custom", 200);
    ctx_existing
        .get_mut_response()
        .set_header("Surrogate-Control", "max-age=15");
    assert!(skip_engine.apply_response(&mut ctx_existing));
    assert_eq!(
        first_header(&ctx_existing, SURROGATE_CONTROL_HEADER).as_deref(),
        Some("max-age=15")
    );
    assert_eq!(
        first_header(&ctx_existing, SURROGATE_KEY_HEADER).as_deref(),
        Some("default-key")
    );

    let mut ctx_absent: Context = make_context("/fresh", 200);
    ctx_absent
        .get_mut_response()
        .set_header("x-short", "1")
        .set_header("x-same-len-17-hdr", "2");
    assert!(skip_engine.apply_response(&mut ctx_absent));
    assert_eq!(
        first_header(&ctx_absent, SURROGATE_CONTROL_HEADER).as_deref(),
        Some("max-age=3600")
    );

    let strip_engine: SurrogateControlEngine = SurrogateControlConfig::default()
        .with_strip_downstream_headers(true)
        .with_path_rule(
            SurrogatePathRule::from_prefix(
                "/origin",
                SurrogatePolicy::default().with_max_age_secs(90),
            )
            .with_strip_downstream_headers(false),
        )
        .build()
        .unwrap();

    let mut ctx_clean: Context = make_context("/edge", 200);
    assert!(!strip_engine.apply_response(&mut ctx_clean));

    let mut ctx_other_hdr: Context = make_context("/edge", 200);
    ctx_other_hdr
        .get_mut_response()
        .set_header("x-unrelated", "ok");
    assert!(!strip_engine.apply_response(&mut ctx_other_hdr));

    let mut ctx_leak: Context = make_context("/edge", 500);
    ctx_leak
        .get_mut_response()
        .set_header("Surrogate-Control", "max-age=3600")
        .set_header("Surrogate-Key", "secret-key")
        .set_header("CDN-Cache-Control", "max-age=3600")
        .set_header("Cache-Tag", "secret-tag")
        .set_header("cache-control", "public, max-age=60");
    assert!(strip_engine.apply_response(&mut ctx_leak));
    assert_eq!(first_header(&ctx_leak, SURROGATE_CONTROL_HEADER), None);
    assert_eq!(first_header(&ctx_leak, SURROGATE_KEY_HEADER), None);
    assert_eq!(first_header(&ctx_leak, CDN_CACHE_CONTROL_HEADER), None);
    assert_eq!(first_header(&ctx_leak, CACHE_TAG_HEADER), None);
    assert_eq!(
        first_header(&ctx_leak, CACHE_CONTROL_HEADER).as_deref(),
        Some("public, max-age=60")
    );
    assert_eq!(strip_engine.metrics().get_stripped_headers(), 1);

    let mut ctx_origin: Context = make_context("/origin/data", 200);
    assert!(strip_engine.apply_response(&mut ctx_origin));
    assert_eq!(
        first_header(&ctx_origin, SURROGATE_CONTROL_HEADER).as_deref(),
        Some("max-age=90")
    );
}

#[tokio::test]
async fn global_plugin_hooks_sync_async_and_end_to_end_http_wire() {
    let mut stream: Stream = make_dummy_stream().await;
    let mut ctx_uninit: Context = make_context("/uninit", 200);
    assert!(SurrogateControlPlugin::engine().is_none());
    assert_eq!(SurrogateControlPlugin::metrics().get_total_requests(), 0);
    assert_eq!(
        SurrogateControlRequestHook::try_handle_sync(&mut stream, &mut ctx_uninit),
        Some(Status::Continue)
    );
    assert_eq!(
        SurrogateControlResponseHook::try_handle_sync(&mut stream, &mut ctx_uninit),
        Some(Status::Continue)
    );
    let req_hook: SurrogateControlRequestHook =
        SurrogateControlRequestHook::new(&mut stream, &mut ctx_uninit).await;
    assert_eq!(
        req_hook.handle(&mut stream, &mut ctx_uninit).await,
        Status::Continue
    );
    let resp_hook: SurrogateControlResponseHook =
        SurrogateControlResponseHook::new(&mut stream, &mut ctx_uninit).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut ctx_uninit).await,
        Status::Continue
    );

    let installed: SurrogateControlEngine = SurrogateControlPlugin::init(
        SurrogateControlConfig::from_preset(SurrogatePreset::StaleEdge)
            .with_surrogate_key("global-edge")
            .with_cdn_cache_control("max-age=300")
            .with_emit_cache_tag(true),
    )
    .unwrap();
    assert!(SurrogateControlPlugin::engine().is_some());
    assert_eq!(
        SurrogateControlPlugin::init(SurrogateControlConfig::default()).unwrap_err(),
        SurrogateConfigError::AlreadyInitialized
    );

    let mut ctx_init: Context = make_context("/live", 200);
    push_req_header(
        &mut ctx_init,
        SURROGATE_CAPABILITY_HEADER,
        "fastly=\"Surrogate/1.0 ESI/1.0\"",
    );
    assert_eq!(
        SurrogateControlRequestHook::try_handle_sync(&mut stream, &mut ctx_init),
        Some(Status::Continue)
    );
    assert!(
        SurrogateControlPlugin::capabilities(&ctx_init)
            .unwrap()
            .get_supports_esi()
    );
    assert_eq!(
        SurrogateControlResponseHook::try_handle_sync(&mut stream, &mut ctx_init),
        Some(Status::Continue)
    );
    assert_eq!(
        first_header(&ctx_init, SURROGATE_CONTROL_HEADER).as_deref(),
        Some("max-age=300, stale-while-revalidate=60, stale-if-error=86400")
    );
    assert_eq!(
        first_header(&ctx_init, SURROGATE_KEY_HEADER).as_deref(),
        Some("global-edge")
    );
    assert_eq!(
        first_header(&ctx_init, CACHE_TAG_HEADER).as_deref(),
        Some("global-edge")
    );
    assert_eq!(
        first_header(&ctx_init, CDN_CACHE_CONTROL_HEADER).as_deref(),
        Some("max-age=300")
    );

    let req_hook2: SurrogateControlRequestHook =
        SurrogateControlRequestHook::new(&mut stream, &mut ctx_init).await;
    assert_eq!(
        req_hook2.handle(&mut stream, &mut ctx_init).await,
        Status::Continue
    );
    let resp_hook2: SurrogateControlResponseHook =
        SurrogateControlResponseHook::new(&mut stream, &mut ctx_init).await;
    assert_eq!(
        resp_hook2.handle(&mut stream, &mut ctx_init).await,
        Status::Continue
    );

    struct DemoRoute;

    impl ServerHook for DemoRoute {
        async fn new(_: &mut Stream, _: &mut Context) -> Self {
            Self
        }

        async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
            let esi: bool = SurrogateControlPlugin::capabilities(ctx)
                .map(|c: SurrogateCapabilities| c.get_supports_esi())
                .unwrap_or(false);
            SurrogateControlPlugin::add_keys(ctx, &["article-7"]);
            let body: &str = if esi { "esi=true" } else { "esi=false" };
            ctx.get_mut_response()
                .set_status_code(HttpStatus::Ok.code())
                .set_body(body);
            Status::Continue
        }
    }

    struct WireSendHook;

    impl ServerHook for WireSendHook {
        async fn new(_: &mut Stream, _: &mut Context) -> Self {
            Self
        }

        async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
            Status::Continue
        }
    }

    let probe: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = probe.local_addr().unwrap();
    drop(probe);

    let mut cfg: ServerConfig = ServerConfig::default();
    cfg.set_address(addr.to_string())
        .set_protocol(ServerProtocol::Http1);
    let mut server: Server = Server::default();
    server
        .server_config(cfg)
        .request_middleware::<SurrogateControlRequestHook>()
        .route::<DemoRoute>("/article")
        .response_middleware::<SurrogateControlResponseHook>()
        .response_middleware::<WireSendHook>();
    let control: ServerControlHook = server.run().await.unwrap();

    let mut client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let raw_req: &[u8] = b"GET /article HTTP/1.1\r\nHost: example.com\r\nSurrogate-Capability: cdn=\"Surrogate/1.0 ESI/1.0\"\r\nConnection: close\r\n\r\n";
    client.write_all(raw_req).await.unwrap();
    let mut resp_bytes: Vec<u8> = Vec::new();
    let read_res: Result<io::Result<usize>, Elapsed> =
        timeout(Duration::from_secs(5), client.read_to_end(&mut resp_bytes)).await;
    assert!(read_res.unwrap().unwrap() > 0);
    let wire_text: String = String::from_utf8_lossy(&resp_bytes).into_owned();
    let lower: String = wire_text.to_ascii_lowercase();
    assert!(lower.contains(
        "surrogate-control:max-age=300, stale-while-revalidate=60, stale-if-error=86400"
    ));
    assert!(lower.contains("surrogate-key:global-edge article-7"));
    assert!(lower.contains("cache-tag:global-edge,article-7"));
    assert!(lower.contains("cdn-cache-control:max-age=300"));
    assert!(lower.contains("cache-control:max-age=60"));
    assert!(wire_text.ends_with("esi=true"));

    let mut client2: TcpStream = TcpStream::connect(addr).await.unwrap();
    let raw_req2: &[u8] =
        b"GET /article HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
    client2.write_all(raw_req2).await.unwrap();
    let mut resp_bytes2: Vec<u8> = Vec::new();
    let read_res2: Result<io::Result<usize>, Elapsed> = timeout(
        Duration::from_secs(5),
        client2.read_to_end(&mut resp_bytes2),
    )
    .await;
    assert!(read_res2.unwrap().unwrap() > 0);
    let wire_text2: String = String::from_utf8_lossy(&resp_bytes2).into_owned();
    assert!(wire_text2.ends_with("esi=false"));

    control.shutdown().await;
    control.wait().await;

    let global_snap: SurrogateMetricsSnapshot = SurrogateControlPlugin::metrics();
    assert_eq!(
        global_snap.get_total_requests(),
        installed.metrics().get_total_requests()
    );
    assert!(global_snap.get_total_requests() >= 3);
    assert!(global_snap.get_capability_parsed() >= 3);
}

#[test]
fn surrogate_control_large_maps_lut_and_non_empty_response_edges() {
    assert!(!is_cacheable_status(600));
    assert!(is_cacheable_status(200));

    let mut req_hdrs: RequestHeaders = RequestHeaders::default();
    assert!(find_request_header_values(&req_hdrs, SURROGATE_CAPABILITY_HEADER).is_none());
    let mut dq: VecDeque<String> = VecDeque::new();
    dq.push_back("edge=\"Surrogate/1.0\"".to_owned());
    let _: Option<VecDeque<String>> = req_hdrs.insert("x-a".to_owned(), dq.clone());
    assert!(find_request_header_values(&req_hdrs, SURROGATE_CAPABILITY_HEADER).is_none());
    for i in 0..6usize {
        let _: Option<VecDeque<String>> = req_hdrs.insert(format!("x-{i}"), dq.clone());
    }
    assert!(find_request_header_values(&req_hdrs, SURROGATE_CAPABILITY_HEADER).is_none());
    let _: Option<VecDeque<String>> = req_hdrs.insert(SURROGATE_CAPABILITY_HEADER.to_owned(), dq);
    assert!(find_request_header_values(&req_hdrs, SURROGATE_CAPABILITY_HEADER).is_some());

    let mut ctx: Context = Context::default();
    assert!(find_attr_ref(ctx.get_attributes(), SURROGATE_CAPABILITIES_ATTR_MAP_KEY).is_none());
    ctx.set_attribute("p0", 1u8);
    assert!(find_attr_ref(ctx.get_attributes(), SURROGATE_CAPABILITIES_ATTR_MAP_KEY).is_none());
    put_capabilities_slot(&mut ctx, SurrogateCapabilities::default());
    put_capabilities_slot(&mut ctx, SurrogateCapabilities::default());
    let shared: ArcAnySendSync = Arc::clone(
        ctx.get_attributes()
            .get(SURROGATE_CAPABILITIES_ATTR_MAP_KEY)
            .unwrap(),
    );
    put_capabilities_slot(&mut ctx, SurrogateCapabilities::default());
    drop(shared);
    let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().insert(
        SURROGATE_CAPABILITIES_ATTR_MAP_KEY.to_owned(),
        Arc::new(2u8),
    );
    put_capabilities_slot(&mut ctx, SurrogateCapabilities::default());
    for i in 1..7usize {
        ctx.set_attribute(format!("pad_{i}"), i);
    }
    assert!(find_attr_ref(ctx.get_attributes(), SURROGATE_CAPABILITIES_ATTR_MAP_KEY).is_some());
    put_capabilities_slot(&mut ctx, SurrogateCapabilities::default());
    let mut big_miss: Context = Context::default();
    for i in 0..7usize {
        big_miss.set_attribute(format!("bm_{i}"), i);
    }
    assert!(
        find_attr_ref(
            big_miss.get_attributes(),
            SURROGATE_CAPABILITIES_ATTR_MAP_KEY
        )
        .is_none()
    );
    put_capabilities_slot(&mut big_miss, SurrogateCapabilities::default());

    let mut empty_resp_hdrs: ResponseHeaders = ResponseHeaders::default();
    assert!(!has_response_header_ci(
        &empty_resp_hdrs,
        SURROGATE_CONTROL_HEADER
    ));
    let _: Option<VecDeque<String>> =
        empty_resp_hdrs.insert(SURROGATE_CONTROL_HEADER.to_owned(), VecDeque::new());
    assert!(!has_response_header_ci(
        &empty_resp_hdrs,
        SURROGATE_CONTROL_HEADER
    ));
    let mut resp_single: Response = Response::default();
    set_response_header_single(&mut resp_single, SURROGATE_CONTROL_HEADER, "max-age=10");
    set_response_header_single(&mut resp_single, SURROGATE_CONTROL_HEADER, "max-age=20");

    let full_eng: SurrogateControlEngine = SurrogateControlConfig::default()
        .with_default_policy(SurrogatePolicy::default().with_max_age_secs(300))
        .with_surrogate_key("static-k")
        .with_emit_cache_tag(true)
        .with_cdn_cache_control("max-age=300")
        .with_browser_cache_control("max-age=30")
        .with_skip_if_present(false)
        .build()
        .unwrap();
    let mut ctx_nonempty_static: Context = make_context("/item", 200);
    let _: &mut Response = ctx_nonempty_static
        .get_mut_response()
        .set_header("x-pre", "1");
    assert!(full_eng.apply_response(&mut ctx_nonempty_static));
    assert!(first_header(&ctx_nonempty_static, SURROGATE_KEY_HEADER).is_some());
    assert!(first_header(&ctx_nonempty_static, CACHE_TAG_HEADER).is_some());
    assert!(first_header(&ctx_nonempty_static, CDN_CACHE_CONTROL_HEADER).is_some());
    assert!(first_header(&ctx_nonempty_static, CACHE_CONTROL_HEADER).is_some());

    let mut ctx_nonempty_dyn: Context = make_context("/item", 200);
    let _: &mut Response = ctx_nonempty_dyn.get_mut_response().set_header("x-pre", "1");
    SurrogateControlPlugin::add_keys(&mut ctx_nonempty_dyn, &["dyn-k"]);
    assert!(full_eng.apply_response(&mut ctx_nonempty_dyn));
    assert!(
        first_header(&ctx_nonempty_dyn, SURROGATE_KEY_HEADER)
            .unwrap()
            .contains("dyn-k")
    );

    let no_tag_eng: SurrogateControlEngine = SurrogateControlConfig::default()
        .with_default_policy(SurrogatePolicy::default().with_max_age_secs(60))
        .with_emit_cache_tag(false)
        .build()
        .unwrap();
    let mut ctx_dyn_notag: Context = make_context("/item", 200);
    SurrogateControlPlugin::add_keys(&mut ctx_dyn_notag, &["only-sk"]);
    assert!(no_tag_eng.apply_response(&mut ctx_dyn_notag));
    let mut ctx_dyn_notag_pre: Context = make_context("/item", 200);
    let _: &mut Response = ctx_dyn_notag_pre
        .get_mut_response()
        .set_header("x-pre", "1");
    SurrogateControlPlugin::add_keys(&mut ctx_dyn_notag_pre, &["only-sk"]);
    assert!(no_tag_eng.apply_response(&mut ctx_dyn_notag_pre));

    let empty_rule_eng: SurrogateControlEngine = SurrogateControlConfig::default()
        .with_default_policy(SurrogatePolicy::default())
        .without_browser_cache_control()
        .build()
        .unwrap();
    let mut ctx_noop: Context = make_context("/noop", 200);
    assert!(!empty_rule_eng.apply_response(&mut ctx_noop));
    let mut ctx_noop_dyn_bad: Context = make_context("/noop", 200);
    SurrogateControlPlugin::add_keys(&mut ctx_noop_dyn_bad, &["bad key"]);
    assert!(!empty_rule_eng.apply_response(&mut ctx_noop_dyn_bad));
    let mut ctx_noop_dyn_bad_pre: Context = make_context("/noop", 200);
    let _: &mut Response = ctx_noop_dyn_bad_pre
        .get_mut_response()
        .set_header("x-pre", "1");
    SurrogateControlPlugin::add_keys(&mut ctx_noop_dyn_bad_pre, &["bad key"]);
    assert!(!empty_rule_eng.apply_response(&mut ctx_noop_dyn_bad_pre));

    let no_tag_static_eng: SurrogateControlEngine = SurrogateControlConfig::default()
        .with_default_policy(SurrogatePolicy::default().with_max_age_secs(60))
        .with_surrogate_key("only-static")
        .with_emit_cache_tag(false)
        .build()
        .unwrap();
    let mut ctx_static_notag: Context = make_context("/item", 200);
    assert!(no_tag_static_eng.apply_response(&mut ctx_static_notag));
    let mut ctx_static_notag_pre: Context = make_context("/item", 200);
    let _: &mut Response = ctx_static_notag_pre
        .get_mut_response()
        .set_header("x-pre", "1");
    assert!(no_tag_static_eng.apply_response(&mut ctx_static_notag_pre));
    let mut ctx_noop_pre: Context = make_context("/noop", 200);
    let _: &mut Response = ctx_noop_pre.get_mut_response().set_header("x-pre", "1");
    assert!(!empty_rule_eng.apply_response(&mut ctx_noop_pre));
    assert!(
        SurrogateControlPlugin::init(
            SurrogateControlConfig::default().with_surrogate_key("bad key")
        )
        .is_err()
    );
}

#[test]
fn surrogate_control_w15_simd_prefilter_and_large_map_edges() {
    assert!(has_control_bytes(b"abc\n"));
    assert!(has_control_bytes(b"abc\x7f"));
    assert!(!has_control_bytes(b"abcdefghijklmnopqrst"));
    assert!(!has_control_bytes(b"abcdefghijklmnopqrstuvwxyz0123456789"));
    assert!(has_control_bytes(b"abcdefghijklmnopqr\x01t"));
    assert!(is_valid_surrogate_key("surrogate-key-012345"));
    assert!(is_valid_surrogate_key(
        "surrogate-key-0123456789abcdefghijkl"
    ));
    assert!(!is_valid_surrogate_key("surrogate-key-0123,5"));
    assert!(!is_valid_surrogate_key("surrogate-key-0123\u{00E9}5"));
    assert!(is_valid_capability_token("Surrogate/1.0-ab"));
    assert!(is_valid_capability_token("Surrogate/1.0-abcdef"));
    assert!(is_valid_capability_token(
        "Surrogate/1.0-0123456789abcdefghijkl"
    ));
    assert!(!is_valid_capability_token("Surrogate/1.0-abc ef"));
    assert!(!is_valid_capability_token("Surrogate/1.0-abc\u{00E9}ef"));

    let p_nsr: Option<String> =
        compile_surrogate_control(&SurrogatePolicy::default().with_no_store_remote(true)).unwrap();
    assert_eq!(p_nsr.as_deref(), Some(DIR_NO_STORE_REMOTE));
    let p_swr: Option<String> =
        compile_surrogate_control(&SurrogatePolicy::default().with_stale_while_revalidate_secs(30))
            .unwrap();
    assert!(p_swr.is_some());
    let p_sie: Option<String> =
        compile_surrogate_control(&SurrogatePolicy::default().with_stale_if_error_secs(60))
            .unwrap();
    assert!(p_sie.is_some());
    let p_cap: Option<String> =
        compile_surrogate_control(&SurrogatePolicy::default().with_content_capability("ESI/1.0"))
            .unwrap();
    assert!(p_cap.is_some());

    let mut big_req_hdrs: RequestHeaders = RequestHeaders::default();
    let mut dq: VecDeque<String> = VecDeque::new();
    dq.push_back("v".to_owned());
    for i in 0..20usize {
        let _: Option<VecDeque<String>> = big_req_hdrs.insert(format!("x-s-{i}"), dq.clone());
    }
    assert!(find_request_header_values(&big_req_hdrs, SURROGATE_CAPABILITY_HEADER).is_none());

    let mut big_ctx: Context = make_context("/x", 200);
    for i in 0..20usize {
        big_ctx.set_attribute(format!("s-{i}"), i);
    }
    assert!(
        find_attr_ref(
            big_ctx.get_attributes(),
            SURROGATE_CAPABILITIES_ATTR_MAP_KEY
        )
        .is_none()
    );
    put_capabilities_slot(&mut big_ctx, SurrogateCapabilities::default());
    assert!(
        find_attr_ref(
            big_ctx.get_attributes(),
            SURROGATE_CAPABILITIES_ATTR_MAP_KEY
        )
        .is_some()
    );
    put_capabilities_slot(&mut big_ctx, SurrogateCapabilities::default());

    let mut resp: Response = Response::default();
    resp.set_header("x-other", "1");
    resp.set_header("x-seventeen-chars", "1");
    resp.set_header(SURROGATE_CONTROL_HEADER, "max-age=60");
    resp.set_header("Surrogate-Control", "old");
    set_response_header_single(&mut resp, SURROGATE_CONTROL_HEADER, "max-age=60");
    resp.get_mut_headers()
        .get_mut(SURROGATE_CONTROL_HEADER)
        .unwrap()
        .clear();
    set_response_header_single(&mut resp, SURROGATE_CONTROL_HEADER, "max-age=120");
    let mut resp_ci_only: Response = Response::default();
    resp_ci_only.set_header("Surrogate-Control", "old");
    set_response_header_single(&mut resp_ci_only, SURROGATE_CONTROL_HEADER, "max-age=60");

    let pref_eng: SurrogateControlEngine = SurrogateControlConfig::default()
        .with_path_rule(SurrogatePathRule::from_prefix(
            "/api",
            SurrogatePolicy::default().with_max_age_secs(30),
        ))
        .with_path_rule(SurrogatePathRule::from_prefix(
            "/app",
            SurrogatePolicy::default().with_max_age_secs(45),
        ))
        .with_path_rule(SurrogatePathRule::from_prefix(
            "/assets/static",
            SurrogatePolicy::default().with_max_age_secs(300),
        ))
        .build()
        .unwrap();
    let mut ctx_short: Context = make_context("/", 200);
    assert!(pref_eng.apply_response(&mut ctx_short));
    let mut ctx_miss: Context = make_context("/zzz/item", 200);
    assert!(pref_eng.apply_response(&mut ctx_miss));
    let mut ctx_loop_miss: Context = make_context("/apx/item", 200);
    assert!(pref_eng.apply_response(&mut ctx_loop_miss));
    let mut h_check: ResponseHeaders = ResponseHeaders::default();
    assert!(!has_response_header_ci(&h_check, SURROGATE_CONTROL_HEADER));
    assert!(!has_any_managed_surrogate_header(&h_check));
    let _: Option<VecDeque<String>> =
        h_check.insert("x-custom".to_owned(), VecDeque::from(["1".to_owned()]));
    let _: Option<VecDeque<String>> =
        h_check.insert("x-nine-ch".to_owned(), VecDeque::from(["1".to_owned()]));
    let _: Option<VecDeque<String>> =
        h_check.insert("x-thirteen-ch".to_owned(), VecDeque::from(["1".to_owned()]));
    assert!(!has_any_managed_surrogate_header(&h_check));
    assert!(!has_response_header_ci(&h_check, CACHE_TAG_HEADER));
    let _: Option<VecDeque<String>> = h_check.insert(CACHE_TAG_HEADER.to_owned(), VecDeque::new());
    assert!(has_any_managed_surrogate_header(&h_check));
    assert!(!has_response_header_ci(&h_check, CACHE_TAG_HEADER));
    let _: Option<VecDeque<String>> = h_check.remove(CACHE_TAG_HEADER);
    let _: Option<VecDeque<String>> = h_check.insert(
        SURROGATE_KEY_HEADER.to_owned(),
        VecDeque::from(["k".to_owned()]),
    );
    assert!(has_any_managed_surrogate_header(&h_check));
    let _: Option<VecDeque<String>> = h_check.remove(SURROGATE_KEY_HEADER);
    let _: Option<VecDeque<String>> = h_check.insert(
        CACHE_CONTROL_HEADER.to_owned(),
        VecDeque::from(["no-store".to_owned()]),
    );
    assert!(has_any_managed_surrogate_header(&h_check));
    let _: Option<VecDeque<String>> = h_check.remove(CACHE_CONTROL_HEADER);
    let _: Option<VecDeque<String>> = h_check.insert(
        CDN_CACHE_CONTROL_HEADER.to_owned(),
        VecDeque::from(["max-age=5".to_owned()]),
    );
    assert!(has_any_managed_surrogate_header(&h_check));
    let full_managed_eng: SurrogateControlEngine = SurrogateControlConfig::default()
        .with_skip_if_present(false)
        .with_surrogate_key("static-key")
        .with_emit_cache_tag(true)
        .with_cdn_cache_control("max-age=60")
        .with_browser_cache_control("public, max-age=10")
        .with_default_policy(SurrogatePolicy::default().with_max_age_secs(120))
        .build()
        .unwrap();
    let mut ctx_slow_static: Context = make_context("/slow-static", 200);
    ctx_slow_static
        .get_mut_response()
        .set_header(CACHE_CONTROL_HEADER, "old");
    assert!(full_managed_eng.apply_response(&mut ctx_slow_static));
    let mut ctx_slow_dyn: Context = make_context("/slow-dyn", 200);
    ctx_slow_dyn
        .get_mut_response()
        .set_header(SURROGATE_CONTROL_HEADER, "max-age=1");
    SurrogateControlPlugin::add_keys(&mut ctx_slow_dyn, &["dyn-1"]);
    assert!(full_managed_eng.apply_response(&mut ctx_slow_dyn));
    let no_ct_eng: SurrogateControlEngine = SurrogateControlConfig::default()
        .with_skip_if_present(false)
        .with_surrogate_key("only-sk")
        .with_emit_cache_tag(false)
        .with_default_policy(SurrogatePolicy::default().with_max_age_secs(30))
        .build()
        .unwrap();
    let mut ctx_slow_noct_static: Context = make_context("/noct-s", 200);
    ctx_slow_noct_static
        .get_mut_response()
        .set_header(SURROGATE_KEY_HEADER, "old");
    assert!(no_ct_eng.apply_response(&mut ctx_slow_noct_static));
    let mut ctx_slow_noct_dyn: Context = make_context("/noct-d", 200);
    ctx_slow_noct_dyn
        .get_mut_response()
        .set_header(SURROGATE_KEY_HEADER, "old");
    SurrogateControlPlugin::add_keys(&mut ctx_slow_noct_dyn, &["dyn-2"]);
    assert!(no_ct_eng.apply_response(&mut ctx_slow_noct_dyn));
    let skip_managed_eng: SurrogateControlEngine = SurrogateControlConfig::default()
        .with_skip_if_present(true)
        .without_browser_cache_control()
        .with_default_policy(SurrogatePolicy::default().with_max_age_secs(30))
        .build()
        .unwrap();
    let mut ctx_skip_present: Context = make_context("/skip-p", 200);
    ctx_skip_present
        .get_mut_response()
        .set_header(SURROGATE_CONTROL_HEADER, "max-age=5");
    assert!(!skip_managed_eng.apply_response(&mut ctx_skip_present));
    let mut ctx_bad_dyn_only: Context = make_context("/bad-dyn", 200);
    ctx_bad_dyn_only
        .get_mut_response()
        .set_header(CACHE_CONTROL_HEADER, "no-cache");
    SurrogateControlPlugin::add_keys(&mut ctx_bad_dyn_only, &["bad key"]);
    assert!(skip_managed_eng.apply_response(&mut ctx_bad_dyn_only));
    let empty_pol_eng: SurrogateControlEngine = SurrogateControlConfig::default()
        .without_browser_cache_control()
        .with_default_policy(SurrogatePolicy::default())
        .build()
        .unwrap();
    let mut ctx_empty_pol: Context = make_context("/empty-pol", 200);
    ctx_empty_pol
        .get_mut_response()
        .set_header(CACHE_CONTROL_HEADER, "no-store");
    assert!(!empty_pol_eng.apply_response(&mut ctx_empty_pol));
}
