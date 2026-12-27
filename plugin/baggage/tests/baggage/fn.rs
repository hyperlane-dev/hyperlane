use super::*;

async fn make_connected_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener =
        TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client)
}

fn make_ctx_with_baggage(headers: &[&str], version: HttpVersion, method: Method) -> Context {
    let mut ctx: Context = Context::default();
    let _: &mut _ = ctx.get_mut_request().set_version(version);
    let _: &mut _ = ctx.get_mut_request().set_method(method);
    let mut deque: VecDeque<String> = VecDeque::new();
    for h in headers {
        deque.push_back((*h).to_owned());
    }
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(BAGGAGE_HEADER_NAME.to_owned(), deque);
    ctx
}

#[test]
fn test_baggage_validators_and_simd_paths() {
    assert_eq!(trim_ows(b" \t foo=bar \t "), b"foo=bar");
    assert_eq!(trim_ows(b"   "), b"");
    assert!(!is_valid_baggage_token(b""));
    assert!(is_valid_baggage_token(b"user-id_01.a~b!"));
    assert!(is_valid_baggage_token(b"abcdefghijklmnop_0123456789"));
    assert!(!is_valid_baggage_token(b"bad key"));
    assert!(!is_valid_baggage_token(b"bad:key"));
    assert!(!is_valid_baggage_token(b"abcdefghijklmnop\x7f"));
    assert!(!is_valid_baggage_token(b"abcdefghijklmno "));
    assert!(!is_valid_baggage_token(b"abcdefghijklmno\x01"));
    assert!(!is_valid_baggage_token(
        "abcdefghijklmno\u{00e9}".as_bytes()
    ));
    assert!(!is_valid_baggage_token(b"short\x7f"));
    assert!(!is_valid_baggage_token(b"short\x01"));
    assert!(!is_valid_baggage_token("short\u{00e9}".as_bytes()));
    assert!(is_valid_baggage_value(b""));
    assert!(is_valid_baggage_value(b"simple-value_123"));
    assert!(is_valid_baggage_value(b"0123456789abcdef_ghijklmnop"));
    assert!(is_valid_baggage_value(b"hello%20world%2Ftest"));
    assert!(is_valid_baggage_value(b"0123456789abcdef%20tail%7E"));
    assert!(!is_valid_baggage_value(b"bad\"quote"));
    assert!(!is_valid_baggage_value(b"bad,comma"));
    assert!(!is_valid_baggage_value(b"bad;semi"));
    assert!(!is_valid_baggage_value(b"bad\\slash"));
    assert!(!is_valid_baggage_value(b"bad space"));
    assert!(!is_valid_baggage_value(b"bad\x7fdel"));
    assert!(!is_valid_baggage_value("bad\u{00e9}utf8".as_bytes()));
    assert!(!is_valid_baggage_value(b"0123456789abcde\""));
    assert!(!is_valid_baggage_value(b"0123456789abcde,"));
    assert!(!is_valid_baggage_value(b"0123456789abcde;"));
    assert!(!is_valid_baggage_value(b"0123456789abcde\\"));
    assert!(!is_valid_baggage_value(b"0123456789abcde "));
    assert!(!is_valid_baggage_value(b"0123456789abcde\x7f"));
    assert!(!is_valid_baggage_value(
        "0123456789abcde\u{00e9}".as_bytes()
    ));
    assert!(!is_valid_baggage_value(b"trailing%"));
    assert!(!is_valid_baggage_value(b"short%2"));
    assert!(!is_valid_baggage_value(b"bad%G0hex"));
    assert!(!is_valid_baggage_value(b"bad%0Ghex"));
}

#[test]
fn test_baggage_error_display_and_presets_and_stack_buf() {
    let errors: [BaggageError; 9] = [
        BaggageError::InvalidKey,
        BaggageError::InvalidValue,
        BaggageError::InvalidPropertyKey,
        BaggageError::InvalidPropertyValue,
        BaggageError::InvalidHeaderName,
        BaggageError::InvalidLimit,
        BaggageError::AlreadyInitialized,
        BaggageError::MalformedHeader,
        BaggageError::LimitsExceeded,
    ];
    for err in errors {
        let rendered: String = err.to_string();
        assert!(!rendered.is_empty());
    }
    let std_cfg: BaggageConfig = BaggageConfig::preset(BaggagePreset::Standard);
    assert_eq!(std_cfg.get_mode(), BaggageMode::Sanitize);
    assert_eq!(std_cfg.get_max_members(), DEFAULT_MAX_MEMBERS);
    let strict_cfg: BaggageConfig = BaggageConfig::preset(BaggagePreset::StrictEnforce);
    assert_eq!(strict_cfg.get_mode(), BaggageMode::Enforce);
    assert_eq!(strict_cfg.get_max_members(), PRESET_STRICT_MAX_MEMBERS);
    assert_eq!(strict_cfg.get_max_bytes(), PRESET_STRICT_MAX_BYTES);
    let echo_cfg: BaggageConfig = BaggageConfig::preset(BaggagePreset::ObservabilityEcho);
    assert!(echo_cfg.get_echo_response_header());
    let min_cfg: BaggageConfig = BaggageConfig::preset(BaggagePreset::MinimalAllowlist);
    assert!(min_cfg.get_strip_properties());
    assert_eq!(min_cfg.get_max_members(), PRESET_MINIMAL_MAX_MEMBERS);
    assert_eq!(min_cfg.get_max_bytes(), PRESET_MINIMAL_MAX_BYTES);
    let mut stack_a: StackBaggageBuf = StackBaggageBuf::new();
    let pad_512: String = "a".repeat(STACK_SERIALIZE_CAP);
    stack_a.push_str(&pad_512);
    stack_a.push_byte(b',');
    stack_a.push_byte(b'x');
    stack_a.push_str("=1");
    let out_a: String = stack_a.into_string();
    assert_eq!(out_a.len(), STACK_SERIALIZE_CAP + 4);
    let mut stack_b: StackBaggageBuf = StackBaggageBuf::new();
    stack_b.push_str(&"b".repeat(STACK_SERIALIZE_CAP - 2));
    stack_b.push_str("overflow_str");
    let out_b: String = stack_b.into_string();
    assert_eq!(out_b.len(), STACK_SERIALIZE_CAP - 2 + 12);
}

#[test]
fn test_baggage_config_validation_and_debug() {
    assert_eq!(
        BaggageConfig::default()
            .with_max_members(0)
            .build()
            .unwrap_err(),
        BaggageError::InvalidLimit
    );
    assert_eq!(
        BaggageConfig::default()
            .with_max_bytes(0)
            .build()
            .unwrap_err(),
        BaggageError::InvalidLimit
    );
    assert_eq!(
        BaggageConfig::default()
            .with_max_key_len(0)
            .build()
            .unwrap_err(),
        BaggageError::InvalidLimit
    );
    assert_eq!(
        BaggageConfig::default()
            .with_max_value_len(0)
            .build()
            .unwrap_err(),
        BaggageError::InvalidLimit
    );
    assert_eq!(
        BaggageConfig::default()
            .with_response_header_name("")
            .build()
            .unwrap_err(),
        BaggageError::InvalidHeaderName
    );
    assert_eq!(
        BaggageConfig::default()
            .with_response_header_name("a".repeat(MAX_HEADER_NAME_LEN + 1))
            .build()
            .unwrap_err(),
        BaggageError::InvalidHeaderName
    );
    assert_eq!(
        BaggageConfig::default()
            .with_allow_key("bad key")
            .build()
            .unwrap_err(),
        BaggageError::InvalidKey
    );
    assert_eq!(
        BaggageConfig::default()
            .with_max_key_len(2)
            .with_allow_key("abc")
            .build()
            .unwrap_err(),
        BaggageError::InvalidKey
    );
    assert_eq!(
        BaggageConfig::default()
            .with_deny_key("bad key")
            .build()
            .unwrap_err(),
        BaggageError::InvalidKey
    );
    assert_eq!(
        BaggageConfig::default()
            .with_max_key_len(2)
            .with_deny_key("abc")
            .build()
            .unwrap_err(),
        BaggageError::InvalidKey
    );
    assert_eq!(
        BaggageConfig::default()
            .with_default_entry(BaggageEntry::pair("bad key", "v"))
            .build()
            .unwrap_err(),
        BaggageError::InvalidKey
    );
    assert_eq!(
        BaggageConfig::default()
            .with_max_key_len(2)
            .with_default_entry(BaggageEntry::pair("abc", "v"))
            .build()
            .unwrap_err(),
        BaggageError::InvalidKey
    );
    assert_eq!(
        BaggageConfig::default()
            .with_default_entry(BaggageEntry::pair("k", "bad,val"))
            .build()
            .unwrap_err(),
        BaggageError::InvalidValue
    );
    assert_eq!(
        BaggageConfig::default()
            .with_max_value_len(2)
            .with_default_entry(BaggageEntry::pair("k", "abc"))
            .build()
            .unwrap_err(),
        BaggageError::InvalidValue
    );
    assert_eq!(
        BaggageConfig::default()
            .with_default_entry(
                BaggageEntry::pair("k", "v").with_property(BaggageProperty::flag("bad prop"))
            )
            .build()
            .unwrap_err(),
        BaggageError::InvalidPropertyKey
    );
    assert_eq!(
        BaggageConfig::default()
            .with_default_entry(
                BaggageEntry::pair("k", "v")
                    .with_property(BaggageProperty::with_value("p", "bad;val"))
            )
            .build()
            .unwrap_err(),
        BaggageError::InvalidPropertyValue
    );
    let engine: BaggageEngine = BaggageConfig::default()
        .with_default_entry(BaggageEntry::pair("env", "dev"))
        .with_default_entry(
            BaggageEntry::pair("env", "prod")
                .with_property(BaggageProperty::with_value("tier", "1"))
                .with_property(BaggageProperty::flag("ro")),
        )
        .with_response_header_name("X-Baggage")
        .with_echo_response_header(true)
        .with_preserve_existing_response_header(true)
        .with_reject_body("bad baggage")
        .build()
        .unwrap();
    let dbg: String = format!("{engine:?}");
    assert!(dbg.contains(ENGINE_DEBUG_NAME));
}

#[test]
fn test_baggage_sanitize_filtering_truncation_and_response() {
    let engine: BaggageEngine = BaggageConfig::default()
        .with_mode(BaggageMode::Sanitize)
        .with_max_members(3)
        .with_max_bytes(130)
        .with_max_key_len(12)
        .with_max_value_len(12)
        .with_allow_key("user")
        .with_allow_key("tenant")
        .with_allow_key("region")
        .with_allow_key("secret")
        .with_deny_key("secret")
        .with_default_entry(BaggageEntry::pair("region", "us-east"))
        .with_default_entry(BaggageEntry::pair("extra", "1"))
        .with_echo_response_header(true)
        .with_preserve_existing_response_header(true)
        .build()
        .unwrap();
    let mut ctx: Context = make_ctx_with_baggage(
        &[
            " user = alice ; role = admin ; active , badmember , =noval , secret=nope , other=drop , user=bob;v=2",
            "tenant=acme,toolongkeyname=1,region=eu,extra_cut=overflow_bytes_exceeding_budget_limit_01234567890123456789",
        ],
        HttpVersion::Http1_1,
        Method::Get,
    );
    assert_eq!(
        engine.process_request_sync(&mut ctx),
        Some(Status::Continue)
    );
    let snap_ctx: BaggageContext = BaggagePlugin::get_context(&ctx).unwrap();
    assert!(snap_ctx.get_sanitized());
    assert!(snap_ctx.get_truncated());
    assert_eq!(snap_ctx.get_value("user"), Some("bob"));
    assert_eq!(snap_ctx.get_value("tenant"), Some("acme"));
    assert_eq!(snap_ctx.get_value("region"), Some("us-east"));
    assert_eq!(snap_ctx.get_value("secret"), None);
    assert_eq!(snap_ctx.get_value("extra"), None);
    let user_entry: &BaggageEntry = snap_ctx.get_entry("user").unwrap();
    assert_eq!(user_entry.get_properties().len(), 1);
    assert_eq!(
        BaggagePlugin::get_baggage(&ctx, "user"),
        Some("bob".to_owned())
    );
    assert!(BaggagePlugin::get_baggage_entry(&ctx, "user").is_some());
    assert!(BaggagePlugin::format_baggage_header(&ctx).is_some());
    let _: &mut _ = ctx.get_mut_response().set_header("x-other", "1");
    assert!(engine.apply_response(&mut ctx));
    assert!(!engine.apply_response(&mut ctx));
    let mut ctx_defaults: Context = Context::default();
    assert_eq!(
        engine.process_request_sync(&mut ctx_defaults),
        Some(Status::Continue)
    );
    assert!(engine.apply_response(&mut ctx_defaults));
    let mut ctx_mutated_default: Context = Context::default();
    assert_eq!(
        engine.process_request_sync(&mut ctx_mutated_default),
        Some(Status::Continue)
    );
    assert!(
        engine
            .set_entry(
                &mut ctx_mutated_default,
                BaggageEntry::pair("region", "ap-south")
            )
            .is_ok()
    );
    assert!(engine.apply_response(&mut ctx_mutated_default));
    let mut ctx_existing_default: Context =
        make_ctx_with_baggage(&["region=eu"], HttpVersion::Http1_1, Method::Get);
    assert_eq!(
        engine.process_request_sync(&mut ctx_existing_default),
        Some(Status::Continue)
    );
    assert_eq!(
        BaggagePlugin::get_baggage(&ctx_existing_default, "region"),
        Some("eu".to_owned())
    );
    let mut ctx_only_filtered: Context =
        make_ctx_with_baggage(&["secret=1"], HttpVersion::Http1_1, Method::Get);
    assert_eq!(
        engine.process_request_sync(&mut ctx_only_filtered),
        Some(Status::Continue)
    );
    let no_default_echo: BaggageEngine = BaggageConfig::default()
        .with_echo_response_header(true)
        .build()
        .unwrap();
    let mut ctx_no_def: Context = Context::default();
    assert!(
        no_default_echo
            .set_entry(&mut ctx_no_def, BaggageEntry::pair("k", "v"))
            .is_ok()
    );
    assert!(no_default_echo.apply_response(&mut ctx_no_def));
    let mut ctx_empty_deque: Context =
        make_ctx_with_baggage(&[], HttpVersion::Http1_1, Method::Get);
    assert_eq!(
        engine.process_request_sync(&mut ctx_empty_deque),
        Some(Status::Continue)
    );
    let mut ctx_no_attr: Context = Context::default();
    assert!(!engine.apply_response(&mut ctx_no_attr));
    let _: &mut Context = ctx_no_attr.set_attribute(BAGGAGE_ATTR, BaggageContext::default());
    assert!(!engine.apply_response(&mut ctx_no_attr));
    assert_eq!(BaggageContext::default().to_header_value(), None);
    let silent_engine: BaggageEngine = BaggageConfig::default().build().unwrap();
    assert!(!silent_engine.apply_response(&mut ctx_defaults));
    let cap_engine: BaggageEngine = BaggageConfig::default()
        .with_max_members(1)
        .with_default_entry(BaggageEntry::pair("d1", "1"))
        .with_default_entry(BaggageEntry::pair("d2", "2"))
        .with_strip_properties(true)
        .build()
        .unwrap();
    let mut ctx_cap: Context = Context::default();
    assert_eq!(
        cap_engine.process_request_sync(&mut ctx_cap),
        Some(Status::Continue)
    );
    assert_eq!(
        BaggagePlugin::get_context(&ctx_cap)
            .unwrap()
            .get_entries()
            .len(),
        1
    );
    let mut ctx_cap_empty: Context = make_ctx_with_baggage(&[], HttpVersion::Http1_1, Method::Get);
    assert_eq!(
        cap_engine.process_request_sync(&mut ctx_cap_empty),
        Some(Status::Continue)
    );
    let mut ctx_strip: Context = make_ctx_with_baggage(
        &["k1=v1;p1=x;flag1,k2=v2"],
        HttpVersion::Http1_1,
        Method::Get,
    );
    assert_eq!(
        cap_engine.process_request_sync(&mut ctx_strip),
        Some(Status::Continue)
    );
    let stripped_entry: BaggageEntry = BaggagePlugin::get_baggage_entry(&ctx_strip, "k1").unwrap();
    assert!(stripped_entry.get_properties().is_empty());
    assert!(
        BaggagePlugin::get_context(&ctx_strip)
            .unwrap()
            .get_truncated()
    );
    assert_eq!(
        cap_engine.set_entry(&mut ctx_strip, BaggageEntry::pair("k2", "v2")),
        Err(BaggageError::LimitsExceeded)
    );
    assert!(
        cap_engine
            .set_entry(&mut ctx_strip, BaggageEntry::pair("k1", "updated"))
            .is_ok()
    );
    assert_eq!(
        cap_engine.set_entry(&mut ctx_strip, BaggageEntry::pair("bad key", "v")),
        Err(BaggageError::InvalidKey)
    );
    let metrics: BaggageMetricsSnapshot = engine.metrics();
    assert!(metrics.get_total_requests() >= 3);
    assert!(metrics.get_parsed_headers() >= 1);
    assert!(metrics.get_members_parsed() >= 2);
    assert!(metrics.get_members_filtered() >= 2);
    assert!(metrics.get_sanitized_headers() >= 1);
    assert!(metrics.get_response_headers_written() >= 2);
    assert!(metrics.get_fast_path_hits() >= 2);
}

#[tokio::test]
async fn test_baggage_enforce_rejections_and_wire_fallback() {
    let engine: BaggageEngine = BaggageConfig::default()
        .with_mode(BaggageMode::Enforce)
        .with_max_members(2)
        .with_max_bytes(40)
        .with_max_key_len(6)
        .with_max_value_len(8)
        .build()
        .unwrap();
    let bad_inputs: [&str; 12] = [
        "",
        "noequals",
        "bad key=1",
        "toolongk=1",
        "k=bad value",
        "k=toolongvalue",
        "k=1;",
        "k=1;bad prop=1",
        "k=1;p=bad\"val",
        "k=1;bad flag",
        "a=1,b=2,c=3",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=1",
    ];
    for header in bad_inputs {
        let mut ctx: Context = make_ctx_with_baggage(&[header], HttpVersion::Http1_1, Method::Get);
        assert_eq!(engine.process_request_sync(&mut ctx), None);
        assert!(take_reject_marker(&mut ctx));
    }
    let (mut h1_stream, mut h1_client): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut h1_ctx: Context =
        make_ctx_with_baggage(&["bad;only"], HttpVersion::Http1_1, Method::Get);
    assert_eq!(engine.process_request_sync(&mut h1_ctx), None);
    assert_eq!(
        engine
            .process_request_async(&mut h1_stream, &mut h1_ctx)
            .await,
        Status::Reject
    );
    drop(h1_stream);
    let mut h1_wire: Vec<u8> = Vec::new();
    let _: usize = h1_client.read_to_end(&mut h1_wire).await.unwrap();
    let h1_text: String = String::from_utf8(h1_wire).unwrap();
    assert!(h1_text.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    assert!(h1_text.ends_with(DEFAULT_REJECT_BODY));
    let (mut h2_stream, mut h2_client): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut h2_ctx: Context = make_ctx_with_baggage(&["bad"], HttpVersion::Http2, Method::Get);
    assert_eq!(
        engine
            .process_request_async(&mut h2_stream, &mut h2_ctx)
            .await,
        Status::Reject
    );
    drop(h2_stream);
    let mut h2_wire: Vec<u8> = Vec::new();
    let _: usize = h2_client.read_to_end(&mut h2_wire).await.unwrap();
    assert!(!h2_wire.is_empty());
    let (mut head_stream, mut head_client): (Stream, TcpStream) =
        make_connected_stream_pair().await;
    let mut head_ctx: Context = make_ctx_with_baggage(&["bad"], HttpVersion::Http1_1, Method::Head);
    assert_eq!(
        engine
            .process_request_async(&mut head_stream, &mut head_ctx)
            .await,
        Status::Reject
    );
    drop(head_stream);
    let mut head_wire: Vec<u8> = Vec::new();
    let _: usize = head_client.read_to_end(&mut head_wire).await.unwrap();
    let head_text: String = String::from_utf8(head_wire).unwrap();
    assert!(head_text.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    assert!(head_text.ends_with("\r\n\r\n"));
    let (mut ok_stream, _): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ok_ctx: Context =
        make_ctx_with_baggage(&["a=1,b=2"], HttpVersion::Http1_1, Method::Get);
    assert_eq!(
        engine
            .process_request_async(&mut ok_stream, &mut ok_ctx)
            .await,
        Status::Continue
    );
    assert_eq!(engine.metrics().get_rejected_requests(), 15);
}

#[tokio::test]
async fn test_baggage_plugin_global_lifecycle_and_hooks() {
    let (mut stream, _): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx: Context = Context::default();
    assert!(BaggagePlugin::engine().is_none());
    assert!(BaggagePlugin::metrics().is_none());
    assert_eq!(
        BaggageRequestHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let req_hook_uninit: BaggageRequestHook = BaggageRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_hook_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    assert_eq!(
        BaggageResponseHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let resp_hook_uninit: BaggageResponseHook =
        BaggageResponseHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        resp_hook_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    assert!(!BaggagePlugin::remove_baggage(&mut ctx, "missing"));
    assert!(BaggagePlugin::set_baggage(&mut ctx, "k0", "v0").is_ok());
    assert!(BaggagePlugin::set_baggage(&mut ctx, "k0", "v0_updated").is_ok());
    assert!(!BaggagePlugin::remove_baggage(&mut ctx, "nope"));
    assert!(BaggagePlugin::remove_baggage(&mut ctx, "k0"));
    for idx in 0..DEFAULT_MAX_MEMBERS {
        assert!(BaggagePlugin::set_baggage(&mut ctx, format!("k{idx}"), "v").is_ok());
    }
    assert_eq!(
        BaggagePlugin::set_baggage(&mut ctx, "overflow_key", "v"),
        Err(BaggageError::LimitsExceeded)
    );
    assert_eq!(
        BaggagePlugin::set_baggage(&mut ctx, "bad key", "v"),
        Err(BaggageError::InvalidKey)
    );
    assert_eq!(
        BaggagePlugin::init(BaggageConfig::default().with_max_members(0)).unwrap_err(),
        BaggageError::InvalidLimit
    );
    let installed: BaggageEngine = BaggagePlugin::init(
        BaggageConfig::default()
            .with_mode(BaggageMode::Enforce)
            .with_echo_response_header(true)
            .with_default_entry(BaggageEntry::pair("service", "edge")),
    )
    .unwrap();
    assert_eq!(
        BaggagePlugin::init(BaggageConfig::default()).unwrap_err(),
        BaggageError::AlreadyInitialized
    );
    assert!(BaggagePlugin::engine().is_some());
    assert!(BaggagePlugin::metrics().is_some());
    let mut keepalive_ctx: Context =
        make_ctx_with_baggage(&["trace=123;hop=1"], HttpVersion::Http1_1, Method::Get);
    assert_eq!(
        BaggageRequestHook::try_handle_sync(&mut stream, &mut keepalive_ctx),
        Some(Status::Continue)
    );
    assert!(BaggagePlugin::set_baggage(&mut keepalive_ctx, "added", "yes").is_ok());
    let resp_hook: BaggageResponseHook =
        BaggageResponseHook::new(&mut stream, &mut keepalive_ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut keepalive_ctx).await,
        Status::Continue
    );
    assert_eq!(
        BaggageRequestHook::try_handle_sync(&mut stream, &mut keepalive_ctx),
        Some(Status::Continue)
    );
    let mut bad_ctx: Context =
        make_ctx_with_baggage(&["broken"], HttpVersion::Http1_1, Method::Get);
    let req_hook: BaggageRequestHook = BaggageRequestHook::new(&mut stream, &mut bad_ctx).await;
    assert_eq!(
        req_hook.handle(&mut stream, &mut bad_ctx).await,
        Status::Reject
    );
    let worker: thread::JoinHandle<()> = thread::spawn(move || {
        let mut tctx: Context = Context::default();
        let _: Option<Status> = installed.process_request_sync(&mut tctx);
    });
    worker.join().unwrap();
    let final_metrics: BaggageMetricsSnapshot = BaggagePlugin::metrics().unwrap();
    assert!(final_metrics.get_total_requests() >= 4);
    assert!(final_metrics.get_rejected_requests() >= 1);
    assert!(final_metrics.get_response_headers_written() >= 1);
}

#[test]
fn test_baggage_fast_paths_large_maps_and_slot_reuse_edges() {
    let mut small_hdrs: RequestHeaders = RequestHeaders::default();
    assert!(find_request_header_values(&small_hdrs, BAGGAGE_HEADER_NAME).is_none());
    let mut dq: VecDeque<String> = VecDeque::new();
    dq.push_back("k=v".to_owned());
    let _: Option<VecDeque<String>> = small_hdrs.insert("x-other".to_owned(), dq.clone());
    assert!(find_request_header_values(&small_hdrs, BAGGAGE_HEADER_NAME).is_none());
    for i in 0..6usize {
        let _: Option<VecDeque<String>> = small_hdrs.insert(format!("x-h-{i}"), dq.clone());
    }
    assert!(find_request_header_values(&small_hdrs, BAGGAGE_HEADER_NAME).is_none());
    let _: Option<VecDeque<String>> = small_hdrs.insert(BAGGAGE_HEADER_NAME.to_owned(), dq.clone());
    assert!(find_request_header_values(&small_hdrs, BAGGAGE_HEADER_NAME).is_some());

    let mut ctx: Context = Context::default();
    assert!(find_baggage_ref(ctx.get_attributes()).is_none());
    ctx.set_attribute("k0", 1u8);
    assert!(find_baggage_ref(ctx.get_attributes()).is_none());
    mutate_baggage_slot(&mut ctx, &mut |b: &mut BaggageContext| {
        b.set_raw_bytes(7);
    });
    assert_eq!(
        find_baggage_ref(ctx.get_attributes())
            .unwrap()
            .get_raw_bytes(),
        7
    );
    let shared: ArcAnySendSync =
        Arc::clone(ctx.get_attributes().get(BAGGAGE_ATTR_MAP_KEY).unwrap());
    mutate_baggage_slot(&mut ctx, &mut |b: &mut BaggageContext| {
        b.set_raw_bytes(9);
    });
    drop(shared);
    assert_eq!(
        find_baggage_ref(ctx.get_attributes())
            .unwrap()
            .get_raw_bytes(),
        9
    );
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(BAGGAGE_ATTR_MAP_KEY.to_owned(), Arc::new(42u8));
    mutate_baggage_slot(&mut ctx, &mut |b: &mut BaggageContext| {
        b.set_raw_bytes(11);
    });
    assert_eq!(
        find_baggage_ref(ctx.get_attributes())
            .unwrap()
            .get_raw_bytes(),
        11
    );
    for i in 1..7usize {
        ctx.set_attribute(format!("pad_{i}"), i);
    }
    assert_eq!(
        find_baggage_ref(ctx.get_attributes())
            .unwrap()
            .get_raw_bytes(),
        11
    );
    mutate_baggage_slot(&mut ctx, &mut |b: &mut BaggageContext| {
        b.set_raw_bytes(13);
    });
    assert_eq!(
        find_baggage_ref(ctx.get_attributes())
            .unwrap()
            .get_raw_bytes(),
        13
    );
    let mut big_miss: Context = Context::default();
    for i in 0..7usize {
        big_miss.set_attribute(format!("m_{i}"), i);
    }
    assert!(find_baggage_ref(big_miss.get_attributes()).is_none());
    mutate_baggage_slot(&mut big_miss, &mut |b: &mut BaggageContext| {
        b.set_raw_bytes(5);
    });

    let mut resp: Response = Response::default();
    set_response_header_in_place(&mut resp, BAGGAGE_HEADER_NAME, "a=1");
    set_response_header_in_place(&mut resp, BAGGAGE_HEADER_NAME, "a=1");
    set_response_header_in_place(&mut resp, BAGGAGE_HEADER_NAME, "a=2");
    assert_eq!(
        resp.try_get_header_front(BAGGAGE_HEADER_NAME).as_deref(),
        Some("a=2")
    );
    let _: Option<VecDeque<String>> = resp
        .get_mut_headers()
        .insert("x-empty-bag".to_owned(), VecDeque::new());
    set_response_header_in_place(&mut resp, "x-empty-bag", "b=3");
    assert_eq!(
        resp.try_get_header_front("x-empty-bag").as_deref(),
        Some("b=3")
    );
    set_response_header_in_place(&mut resp, "x-new-bag", "c=4");
    assert_eq!(
        resp.try_get_header_front("x-new-bag").as_deref(),
        Some("c=4")
    );

    let mut sb: StackBaggageBuf = StackBaggageBuf::new();
    let long_seg: String = "a".repeat(600);
    sb.push_str(long_seg.as_str());
    assert_eq!(sb.as_str().len(), 600);

    let eng: BaggageEngine = BaggageEngine::from_config(
        BaggageConfig::default()
            .with_default_entry(BaggageEntry::pair("env", "prod"))
            .with_echo_response_header(true),
    )
    .unwrap();
    let mut absent_ctx: Context = Context::default();
    assert_eq!(
        eng.process_request_sync(&mut absent_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        eng.process_request_sync(&mut absent_ctx),
        Some(Status::Continue)
    );
    mutate_baggage_slot(&mut absent_ctx, &mut |b: &mut BaggageContext| {
        b.set_raw_bytes(5);
    });
    assert_eq!(
        eng.process_request_sync(&mut absent_ctx),
        Some(Status::Continue)
    );
    mutate_baggage_slot(&mut absent_ctx, &mut |b: &mut BaggageContext| {
        b.set_truncated(true);
    });
    assert_eq!(
        eng.process_request_sync(&mut absent_ctx),
        Some(Status::Continue)
    );
    mutate_baggage_slot(&mut absent_ctx, &mut |b: &mut BaggageContext| {
        b.set_sanitized(true);
    });
    assert_eq!(
        eng.process_request_sync(&mut absent_ctx),
        Some(Status::Continue)
    );
    mutate_baggage_slot(&mut absent_ctx, &mut |b: &mut BaggageContext| {
        b.get_mut_entries().clear();
    });
    assert_eq!(
        eng.process_request_sync(&mut absent_ctx),
        Some(Status::Continue)
    );
}

#[test]
fn baggage_wave14_sse2_high_bit_and_large_map_coverage() {
    let hi_first: [u8; 24] = [
        b'a', b'b', b'c', b'd', b'e', b'f', b'g', 0x80, b'i', b'j', b'k', b'l', b'm', b'n', b'o',
        b'p', b'q', b'r', b's', b't', b'u', b'v', b'w', b'x',
    ];
    let hi_tail: [u8; 24] = [
        b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h', b'i', b'j', b'k', b'l', b'm', b'n', b'o',
        b'p', b'q', b'r', b's', b't', b'u', b'v', b'w', 0x80,
    ];
    assert!(!is_valid_baggage_token(&hi_first));
    assert!(!is_valid_baggage_token(&hi_tail));
    assert!(!is_valid_baggage_token(b"0123456 89abcdef01234567"));
    assert_eq!(scan_baggage_octets(&hi_first), None);
    assert_eq!(scan_baggage_octets(&hi_tail), None);
    assert_eq!(scan_baggage_octets(b"0123456,89abcdef01234567"), None);
    assert_eq!(
        scan_baggage_octets(b"0123456789%bcdef0123456789"),
        Some(true)
    );
    let mut headers: RequestHeaders = RequestHeaders::default();
    for i in 0..20usize {
        let mut q: VecDeque<String> = VecDeque::new();
        q.push_back(format!("k{i}=v{i}"));
        headers.insert(format!("x-h-{i}"), q);
    }
    let mut bag_q: VecDeque<String> = VecDeque::new();
    bag_q.push_back("env=prod".to_owned());
    headers.insert("baggage".to_owned(), bag_q);
    assert!(find_request_header_values(&headers, "baggage").is_some());
    assert!(find_request_header_values(&headers, "x-missing").is_none());

    let mut ctx: Context = Context::default();
    for i in 0..20usize {
        ctx.get_mut_attributes()
            .insert(format!("pad-{i}"), Arc::new(i));
    }
    assert!(find_baggage_ref(ctx.get_attributes()).is_none());
    mutate_baggage_slot(&mut ctx, &mut |b: &mut BaggageContext| {
        b.set_raw_bytes(7);
    });
    assert_eq!(
        find_baggage_ref(ctx.get_attributes()).map(BaggageContext::get_raw_bytes),
        Some(7)
    );
    mutate_baggage_slot(&mut ctx, &mut |b: &mut BaggageContext| {
        b.set_raw_bytes(11);
    });
    assert_eq!(
        find_baggage_ref(ctx.get_attributes()).map(BaggageContext::get_raw_bytes),
        Some(11)
    );

    let long_allow: String = "a".repeat(64);
    let long_deny: String = "d".repeat(64);
    let (mask_a, has_long_a): (u64, bool) =
        build_key_len_mask(&[long_allow.clone(), long_deny.clone()]);
    assert_eq!(mask_a, 0);
    assert!(has_long_a);
    let cfg_long: BaggageConfig = BaggageConfig::default()
        .with_allow_key(long_allow.clone())
        .with_deny_key(long_deny.clone());
    let eng_long: BaggageEngine = BaggageEngine::from_config(cfg_long).unwrap();
    let mut ctx_long: Context = Context::default();
    let hdr_val: String = format!("{long_allow}=1,{long_deny}=2");
    ctx_long
        .get_mut_request()
        .get_mut_headers()
        .insert("baggage".to_owned(), VecDeque::from([hdr_val]));
    assert_eq!(
        eng_long.process_request_sync(&mut ctx_long),
        Some(Status::Continue)
    );

    let mut prop_dst: Vec<BaggageProperty> = vec![
        BaggageProperty {
            key: "p1".to_owned(),
            value: None,
        },
        BaggageProperty {
            key: "p2".to_owned(),
            value: Some("old".to_owned()),
        },
    ];
    write_validated_properties(&mut prop_dst, Some(b"p1=new;p2"));
    assert_eq!(prop_dst[0].try_get_value().as_deref(), Some("new"));
    assert_eq!(prop_dst[1].try_get_value(), &None);

    let mut def_cfg: BaggageConfig = BaggageConfig::default();
    def_cfg = def_cfg.with_default_entry(BaggageEntry::pair("k1", "v1"));
    let def_eng: BaggageEngine = BaggageEngine::from_config(def_cfg).unwrap();
    let mut ctx_def: Context = Context::default();
    ctx_def.get_mut_request().get_mut_headers().insert(
        "baggage".to_owned(),
        VecDeque::from(["a=1;p=1, b=2;q=2".to_owned()]),
    );
    assert_eq!(
        def_eng.process_request_sync(&mut ctx_def),
        Some(Status::Continue)
    );
    ctx_def
        .get_mut_request()
        .get_mut_headers()
        .insert("baggage".to_owned(), VecDeque::from(["a=1".to_owned()]));
    assert_eq!(
        def_eng.process_request_sync(&mut ctx_def),
        Some(Status::Continue)
    );

    let mut big_resp: Response = Response::default();
    for i in 0..20usize {
        big_resp.set_header(format!("x-r-{i}"), "1");
    }
    set_response_header_in_place(&mut big_resp, "baggage", "a=1");
    set_response_header_in_place(&mut big_resp, "baggage", "a=2");
    big_resp
        .get_mut_headers()
        .insert("x-empty".to_owned(), VecDeque::new());
    assert!(!response_has_header(big_resp.get_headers(), "x-empty"));
}

#[test]
fn test_baggage_r88_reject_slot_and_oversized_single_header() {
    let mut ctx_empty_stage: Context = Context::default();
    stage_reject_marker(&mut ctx_empty_stage);
    assert!(take_reject_marker(&mut ctx_empty_stage));
    let mut ctx_sm: Context = Context::default();
    assert!(!take_reject_marker(&mut ctx_sm));
    ctx_sm.set_attribute("other", 1u8);
    assert!(!take_reject_marker(&mut ctx_sm));
    stage_reject_marker(&mut ctx_sm);
    stage_reject_marker(&mut ctx_sm);
    assert!(take_reject_marker(&mut ctx_sm));
    assert!(!take_reject_marker(&mut ctx_sm));
    ctx_sm
        .get_mut_attributes()
        .insert(ATTR_BAGGAGE_REJECT_MAP_KEY.to_owned(), Arc::new(3u8));
    assert!(!take_reject_marker(&mut ctx_sm));
    stage_reject_marker(&mut ctx_sm);
    assert!(take_reject_marker(&mut ctx_sm));
    let mut ctx_big: Context = Context::default();
    for i in 0..20usize {
        ctx_big.set_attribute(format!("k-{i}"), i);
    }
    assert!(!take_reject_marker(&mut ctx_big));
    stage_reject_marker(&mut ctx_big);
    assert!(take_reject_marker(&mut ctx_big));
    let eng: BaggageEngine = BaggageEngine::from_config(BaggageConfig::default()).unwrap();
    let long_val: String = format!("k={}", "a".repeat(600));
    let mut ctx_long: Context = Context::default();
    ctx_long
        .get_mut_request()
        .get_mut_headers()
        .insert(BAGGAGE_HEADER_NAME.to_owned(), VecDeque::from([long_val]));
    assert_eq!(
        eng.process_request_sync(&mut ctx_long),
        Some(Status::Continue)
    );
}
