use super::*;

async fn make_loopback_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client)
}

fn set_req_header(req: &mut Request, name: &str, value: &str) {
    let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(name.to_owned(), vals);
}

#[test]
fn test_request_id_strategies_monotonicity_and_validation() {
    let mut rng: RequestIdRngState = RequestIdRngState::seeded();
    let u1: String = next_uuid_v7_from_state(1_700_000_000_000, &mut rng);
    let u2: String = next_uuid_v7_from_state(1_700_000_000_000, &mut rng);
    assert_eq!(u1.len(), UUID_V7_STR_LEN);
    assert_eq!(u2.len(), UUID_V7_STR_LEN);
    assert_eq!(u1.as_bytes()[14], b'7');
    assert!(b"89ab".contains(&u1.as_bytes()[19]));
    assert!(u2 > u1);
    rng.uuid_seq = UUID_V7_SEQ_MASK;
    let u3: String = next_uuid_v7_from_state(1_699_999_999_999, &mut rng);
    assert_eq!(rng.uuid_last_ms, 1_700_000_000_001);
    assert_eq!(rng.uuid_seq, 0u16);
    assert!(u3 > u2);
    let l1: String = next_ulid_from_state(1_700_000_000_000, &mut rng);
    let l2: String = next_ulid_from_state(1_700_000_000_000, &mut rng);
    assert_eq!(l1.len(), ULID_STR_LEN);
    assert_eq!(l2.len(), ULID_STR_LEN);
    assert!(l2 > l1);
    rng.ulid_rand_lo = u64::MAX;
    rng.ulid_rand_hi = 10;
    let l_before_carry: String = format_ulid(rng.ulid_last_ms, rng.ulid_rand_hi, rng.ulid_rand_lo);
    let l3: String = next_ulid_from_state(1_700_000_000_000, &mut rng);
    assert_eq!(rng.ulid_rand_lo, 0u64);
    assert_eq!(rng.ulid_rand_hi, 11u16);
    assert!(l3 > l_before_carry);
    rng.ulid_rand_lo = u64::MAX;
    rng.ulid_rand_hi = ULID_RAND_HI_MASK;
    let l4: String = next_ulid_from_state(1_699_999_999_999, &mut rng);
    assert_eq!(rng.ulid_last_ms, 1_700_000_000_001);
    assert_eq!(rng.ulid_rand_hi, 0u16);
    assert_eq!(rng.ulid_rand_lo, 0u64);
    assert!(l4 > l3);
    let p_b62_stack: String = generate_prefixed_id("req_", 24, true, &mut rng);
    assert_eq!(p_b62_stack.len(), 28usize);
    assert!(p_b62_stack.starts_with("req_"));
    assert!(is_valid_request_id(&p_b62_stack, 1, 128));
    let p_hex_stack: String = generate_prefixed_id("trc_", 32, false, &mut rng);
    assert_eq!(p_hex_stack.len(), 36usize);
    assert!(p_hex_stack.starts_with("trc_"));
    assert!(is_valid_request_id(&p_hex_stack, 1, 128));
    let p_b62_heap: String = generate_prefixed_id("req_", 140, true, &mut rng);
    assert_eq!(p_b62_heap.len(), 144usize);
    assert!(is_valid_request_id(&p_b62_heap, 1, 256));
    let p_hex_heap: String = generate_prefixed_id("hex_", 140, false, &mut rng);
    assert_eq!(p_hex_heap.len(), 144usize);
    assert!(is_valid_request_id(&p_hex_heap, 1, 256));
    assert!(is_valid_request_id("aZ09._-", 1, 16));
    assert!(is_valid_request_id(
        "0123456789ABCDEFabcdef._-0123456789",
        1,
        64
    ));
    assert!(!is_valid_request_id("", 1, 16));
    assert!(!is_valid_request_id("ab", 3, 16));
    assert!(!is_valid_request_id("abcdef", 1, 4));
    assert!(!is_valid_request_id("bad\r\nid", 1, 32));
    assert!(!is_valid_request_id(
        "0123456789abcde!0123456789abcdef",
        1,
        64
    ));
    assert!(!is_valid_request_id(
        "0123456789abcdef0123456789abcde\n",
        1,
        64
    ));
    assert!(!is_valid_request_id("0123456789abcdef tail", 1, 64));
    assert!(!is_valid_request_id("0123456789abcdef\x7f", 1, 64));
    assert_eq!(format!("{:?}", RequestIdStrategy::default()), "UuidV7");
    assert_eq!(format!("{:?}", RequestIdStrategy::Ulid), "Ulid");
    assert!(
        format!(
            "{:?}",
            RequestIdStrategy::PrefixedBase62 {
                prefix: "req_".to_owned(),
                random_len: 12
            }
        )
        .contains("PrefixedBase62")
    );
    assert!(
        format!(
            "{:?}",
            RequestIdStrategy::PrefixedHex {
                prefix: "hex_".to_owned(),
                random_len: 12
            }
        )
        .contains("PrefixedHex")
    );
    let custom_strat: RequestIdStrategy =
        RequestIdStrategy::Custom(Arc::new(|| "custom-id-1".to_owned()));
    assert_eq!(format!("{custom_strat:?}"), DEBUG_CUSTOM_GENERATOR);
    assert_eq!(generate_request_id(&RequestIdStrategy::UuidV7).len(), 36);
    assert_eq!(generate_request_id(&RequestIdStrategy::Ulid).len(), 26);
    assert_eq!(
        generate_request_id(&RequestIdStrategy::PrefixedBase62 {
            prefix: "req_".to_owned(),
            random_len: 16,
        })
        .len(),
        20
    );
    assert_eq!(
        generate_request_id(&RequestIdStrategy::PrefixedHex {
            prefix: "hex_".to_owned(),
            random_len: 16,
        })
        .len(),
        20
    );
    assert_eq!(generate_request_id(&custom_strat), "custom-id-1");
}

#[test]
fn test_request_id_config_validation_errors_and_helpers() {
    assert_eq!(
        RequestIdEngine::try_new(RequestIdConfig::default().with_header_name("")).err(),
        Some(RequestIdError::InvalidHeaderName(String::new()))
    );
    assert_eq!(
        RequestIdEngine::try_new(RequestIdConfig::default().with_header_name("bad header")).err(),
        Some(RequestIdError::InvalidHeaderName("bad header".to_owned()))
    );
    assert_eq!(
        RequestIdEngine::try_new(RequestIdConfig::default().with_response_header_name("bad\r\n"))
            .err(),
        Some(RequestIdError::InvalidHeaderName("bad\r\n".to_owned()))
    );
    assert_eq!(
        RequestIdEngine::try_new(RequestIdConfig::default().with_fallback_headers(["bad name"]))
            .err(),
        Some(RequestIdError::InvalidHeaderName("bad name".to_owned()))
    );
    assert_eq!(
        RequestIdEngine::try_new(RequestIdConfig::default().with_attribute_key("")).err(),
        Some(RequestIdError::InvalidAttributeKey)
    );
    assert_eq!(
        RequestIdEngine::try_new(RequestIdConfig::default().with_attribute_key("bad\"key")).err(),
        Some(RequestIdError::InvalidAttributeKey)
    );
    assert_eq!(
        RequestIdEngine::try_new(RequestIdConfig::default().with_attribute_key("bad\\key")).err(),
        Some(RequestIdError::InvalidAttributeKey)
    );
    assert_eq!(
        RequestIdEngine::try_new(RequestIdConfig::default().with_attribute_key("bad\x01key")).err(),
        Some(RequestIdError::InvalidAttributeKey)
    );
    assert_eq!(
        RequestIdEngine::try_new(RequestIdConfig::default().with_attribute_key("bad\x7fkey")).err(),
        Some(RequestIdError::InvalidAttributeKey)
    );
    assert_eq!(
        RequestIdEngine::try_new(RequestIdConfig::default().with_length_bounds(0, 16)).err(),
        Some(RequestIdError::InvalidLengthBounds)
    );
    assert_eq!(
        RequestIdEngine::try_new(RequestIdConfig::default().with_length_bounds(32, 16)).err(),
        Some(RequestIdError::InvalidLengthBounds)
    );
    assert_eq!(
        RequestIdEngine::try_new(
            RequestIdConfig::default().with_length_bounds(1, MAX_ALLOWED_ID_LENGTH + 1)
        )
        .err(),
        Some(RequestIdError::InvalidLengthBounds)
    );
    assert_eq!(
        RequestIdEngine::try_new(RequestIdConfig::default().with_strategy(
            RequestIdStrategy::PrefixedBase62 {
                prefix: "req_".to_owned(),
                random_len: 0,
            }
        ))
        .err(),
        Some(RequestIdError::InvalidStrategy)
    );
    assert_eq!(
        RequestIdEngine::try_new(RequestIdConfig::default().with_strategy(
            RequestIdStrategy::PrefixedHex {
                prefix: "bad prefix".to_owned(),
                random_len: 8,
            }
        ))
        .err(),
        Some(RequestIdError::InvalidStrategy)
    );
    assert_eq!(
        RequestIdEngine::try_new(
            RequestIdConfig::default()
                .with_length_bounds(1, 10)
                .with_strategy(RequestIdStrategy::PrefixedBase62 {
                    prefix: "req_".to_owned(),
                    random_len: 8,
                })
        )
        .err(),
        Some(RequestIdError::InvalidStrategy)
    );
    assert_eq!(
        RequestIdEngine::try_new(RequestIdConfig::default().with_excluded_paths(["no-slash"]))
            .err(),
        Some(RequestIdError::InvalidPath("no-slash".to_owned()))
    );
    assert_eq!(
        RequestIdEngine::try_new(RequestIdConfig::default().with_excluded_paths([""])).err(),
        Some(RequestIdError::InvalidPath(String::new()))
    );
    assert_eq!(
        RequestIdEngine::try_new(RequestIdConfig::default().with_excluded_paths(["/bad\x01"]))
            .err(),
        Some(RequestIdError::InvalidPath("/bad\x01".to_owned()))
    );
    assert_eq!(
        RequestIdEngine::try_new(RequestIdConfig::default().with_excluded_paths(["/bad\x7f"]))
            .err(),
        Some(RequestIdError::InvalidPath("/bad\x7f".to_owned()))
    );
    assert_eq!(
        RequestIdEngine::try_new(RequestIdConfig::default().with_excluded_prefixes(["bad"])).err(),
        Some(RequestIdError::InvalidPath("bad".to_owned()))
    );
    for err in [
        RequestIdError::InvalidHeaderName("x".to_owned()),
        RequestIdError::InvalidAttributeKey,
        RequestIdError::InvalidLengthBounds,
        RequestIdError::InvalidStrategy,
        RequestIdError::InvalidPath("p".to_owned()),
        RequestIdError::AlreadyInitialized,
    ] {
        assert!(!err.to_string().is_empty());
    }
    assert_eq!(normalize_path("/health/").unwrap(), "/health");
    assert_eq!(normalize_path("/").unwrap(), "/");
    assert!(prefix_matches_segment("/anything", "/"));
    assert!(prefix_matches_segment("/internal", "/internal"));
    assert!(prefix_matches_segment("/internal/metrics", "/internal"));
    assert!(!prefix_matches_segment("/internal2", "/internal"));
    assert!(!prefix_matches_segment("/api", "/internal"));
    assert_eq!(method_to_bit(&Method::Get), METHOD_BIT_GET);
    assert_eq!(method_to_bit(&Method::Head), METHOD_BIT_HEAD);
    assert_eq!(method_to_bit(&Method::Post), METHOD_BIT_POST);
    assert_eq!(method_to_bit(&Method::Put), METHOD_BIT_PUT);
    assert_eq!(method_to_bit(&Method::Patch), METHOD_BIT_PATCH);
    assert_eq!(method_to_bit(&Method::Delete), METHOD_BIT_DELETE);
    assert_eq!(method_to_bit(&Method::Options), METHOD_BIT_OPTIONS);
    assert_eq!(
        method_to_bit(&Method::Unknown("CUSTOM".to_owned())),
        METHOD_BIT_OTHER
    );
}

#[test]
fn test_request_id_engine_policies_exclusions_and_concurrency() {
    let eng_always: RequestIdEngine = RequestIdEngine::try_new(
        RequestIdConfig::default()
            .with_strategy(RequestIdStrategy::Ulid)
            .with_trust_policy(RequestIdTrustPolicy::AlwaysGenerate)
            .with_normalize_request_header(true)
            .with_echo_response_header(true)
            .with_response_header_name("X-Correlation-Id")
            .with_attribute_key("corr_id"),
    )
    .unwrap();
    assert_eq!(eng_always.generate().len(), ULID_STR_LEN);
    assert!(eng_always.validate("valid-id_123.45"));
    let mut ctx_always: Context = Context::default();
    set_req_header(ctx_always.get_mut_request(), "x-request-id", "caller-id-1");
    assert_eq!(
        eng_always.handle_request_sync(&mut ctx_always),
        Some(Status::Continue)
    );
    let minted: String = eng_always.get_request_id(&ctx_always).unwrap().to_owned();
    assert_ne!(minted, "caller-id-1");
    assert_eq!(minted.len(), ULID_STR_LEN);
    assert_eq!(
        RequestIdPlugin::get_decision(&ctx_always),
        Some(RequestIdDecision::Generated)
    );
    assert_eq!(
        request_header_back(ctx_always.get_request().get_headers(), "x-request-id"),
        Some(minted.as_str())
    );
    eng_always.handle_response_sync(&mut ctx_always);
    assert_eq!(
        ctx_always
            .get_response()
            .get_headers()
            .get("x-correlation-id")
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some(minted.as_str())
    );

    let eng_trust: RequestIdEngine = RequestIdEngine::try_new(
        RequestIdConfig::default()
            .with_trust_policy(RequestIdTrustPolicy::TrustValidOrGenerate)
            .with_fallback_headers([
                "X-Request-Id",
                "X-Correlation-Id",
                "X-Correlation-Id",
                "Request-Id",
            ])
            .with_normalize_request_header(true)
            .with_echo_response_header(false)
            .with_excluded_paths(["/healthz"])
            .with_excluded_prefixes(["/static"])
            .with_excluded_methods([Method::Options]),
    )
    .unwrap();
    let mut ctx_prim: Context = Context::default();
    ctx_prim.get_mut_request().set_path("/api".to_owned());
    set_req_header(
        ctx_prim.get_mut_request(),
        "x-request-id",
        "primary-valid-id",
    );
    assert_eq!(
        eng_trust.handle_request_sync(&mut ctx_prim),
        Some(Status::Continue)
    );
    assert_eq!(
        eng_trust.get_request_id(&ctx_prim),
        Some("primary-valid-id")
    );
    assert_eq!(
        RequestIdPlugin::get_decision(&ctx_prim),
        Some(RequestIdDecision::Propagated)
    );
    eng_trust.handle_response_sync(&mut ctx_prim);
    assert!(ctx_prim.get_response().get_headers().is_empty());

    let mut ctx_alias: Context = Context::default();
    ctx_alias.get_mut_request().set_path("/api".to_owned());
    set_req_header(ctx_alias.get_mut_request(), "request-id", "alias-valid-id");
    assert_eq!(
        eng_trust.handle_request_sync(&mut ctx_alias),
        Some(Status::Continue)
    );
    assert_eq!(eng_trust.get_request_id(&ctx_alias), Some("alias-valid-id"));
    assert_eq!(
        request_header_back(ctx_alias.get_request().get_headers(), "x-request-id"),
        Some("alias-valid-id")
    );

    let mut ctx_bad: Context = Context::default();
    ctx_bad.get_mut_request().set_path("/api".to_owned());
    set_req_header(ctx_bad.get_mut_request(), "x-request-id", "bad\r\nheader");
    assert_eq!(
        eng_trust.handle_request_sync(&mut ctx_bad),
        Some(Status::Continue)
    );
    assert_eq!(
        RequestIdPlugin::get_decision(&ctx_bad),
        Some(RequestIdDecision::InvalidReplaced)
    );

    let mut ctx_absent: Context = Context::default();
    ctx_absent.get_mut_request().set_path("/api".to_owned());
    assert_eq!(
        eng_trust.handle_request_sync(&mut ctx_absent),
        Some(Status::Continue)
    );
    assert_eq!(
        RequestIdPlugin::get_decision(&ctx_absent),
        Some(RequestIdDecision::Generated)
    );

    for (path, method) in [
        ("/healthz", Method::Get),
        ("/static/app.js", Method::Get),
        ("/api", Method::Options),
    ] {
        let mut ex_ctx: Context = Context::default();
        ex_ctx
            .get_mut_request()
            .set_method(method)
            .set_path(path.to_owned());
        assert_eq!(
            eng_trust.handle_request_sync(&mut ex_ctx),
            Some(Status::Continue)
        );
        assert_eq!(
            RequestIdPlugin::get_decision(&ex_ctx),
            Some(RequestIdDecision::Skipped)
        );
    }

    let eng_set: RequestIdEngine = RequestIdEngine::try_new(
        RequestIdConfig::default()
            .with_excluded_paths([
                "/e1", "/e2", "/e3", "/e4", "/e5", "/e6", "/e7", "/e8", "/e9",
            ])
            .with_mode(RequestIdMode::Monitor)
            .with_trust_policy(RequestIdTrustPolicy::TrustValidOrReject400),
    )
    .unwrap();
    let mut ctx_e9: Context = Context::default();
    ctx_e9.get_mut_request().set_path("/e9".to_owned());
    assert_eq!(
        eng_set.handle_request_sync(&mut ctx_e9),
        Some(Status::Continue)
    );
    assert_eq!(
        RequestIdPlugin::get_decision(&ctx_e9),
        Some(RequestIdDecision::Skipped)
    );
    eng_set.handle_response_sync(&mut ctx_e9);

    let mut ctx_mon_ok: Context = Context::default();
    ctx_mon_ok.get_mut_request().set_path("/ok".to_owned());
    set_req_header(ctx_mon_ok.get_mut_request(), "x-request-id", "good-mon-id");
    assert_eq!(
        eng_set.handle_request_sync(&mut ctx_mon_ok),
        Some(Status::Continue)
    );
    assert_eq!(
        RequestIdPlugin::get_decision(&ctx_mon_ok),
        Some(RequestIdDecision::Propagated)
    );

    let mut ctx_mon_bad: Context = Context::default();
    ctx_mon_bad.get_mut_request().set_path("/ok".to_owned());
    set_req_header(ctx_mon_bad.get_mut_request(), "x-request-id", "bad id!");
    assert_eq!(
        eng_set.handle_request_sync(&mut ctx_mon_bad),
        Some(Status::Continue)
    );
    assert_eq!(
        RequestIdPlugin::get_decision(&ctx_mon_bad),
        Some(RequestIdDecision::InvalidRejected)
    );
    assert!(eng_set.get_request_id(&ctx_mon_bad).is_some());

    let mut ctx_mon_absent: Context = Context::default();
    ctx_mon_absent.get_mut_request().set_path("/ok".to_owned());
    assert_eq!(
        eng_set.handle_request_sync(&mut ctx_mon_absent),
        Some(Status::Continue)
    );
    assert_eq!(
        RequestIdPlugin::get_decision(&ctx_mon_absent),
        Some(RequestIdDecision::Generated)
    );

    let eng_nonorm_trust: RequestIdEngine = RequestIdEngine::try_new(
        RequestIdConfig::default()
            .with_trust_policy(RequestIdTrustPolicy::TrustValidOrGenerate)
            .with_normalize_request_header(false)
            .with_fallback_headers(["x-correlation-id"])
            .with_excluded_prefixes(["/only-prefix"]),
    )
    .unwrap();
    let mut ctx_nn1: Context = Context::default();
    ctx_nn1.get_mut_request().set_path("/api".to_owned());
    set_req_header(ctx_nn1.get_mut_request(), "x-correlation-id", "corr-123");
    assert_eq!(
        eng_nonorm_trust.handle_request_sync(&mut ctx_nn1),
        Some(Status::Continue)
    );
    assert!(request_header_back(ctx_nn1.get_request().get_headers(), "x-request-id").is_none());

    let eng_nonorm_rej: RequestIdEngine = RequestIdEngine::try_new(
        RequestIdConfig::default()
            .with_trust_policy(RequestIdTrustPolicy::TrustValidOrReject400)
            .with_normalize_request_header(false)
            .with_fallback_headers(["x-correlation-id"]),
    )
    .unwrap();
    let mut ctx_nn2: Context = Context::default();
    ctx_nn2.get_mut_request().set_path("/api".to_owned());
    set_req_header(ctx_nn2.get_mut_request(), "x-correlation-id", "corr-456");
    assert_eq!(
        eng_nonorm_rej.handle_request_sync(&mut ctx_nn2),
        Some(Status::Continue)
    );
    assert!(request_header_back(ctx_nn2.get_request().get_headers(), "x-request-id").is_none());

    let eng_norm_rej: RequestIdEngine = RequestIdEngine::try_new(
        RequestIdConfig::default()
            .with_trust_policy(RequestIdTrustPolicy::TrustValidOrReject400)
            .with_normalize_request_header(true)
            .with_fallback_headers(["x-correlation-id"]),
    )
    .unwrap();
    let mut ctx_nr: Context = Context::default();
    ctx_nr.get_mut_request().set_path("/api".to_owned());
    set_req_header(ctx_nr.get_mut_request(), "x-correlation-id", "corr-789");
    assert_eq!(
        eng_norm_rej.handle_request_sync(&mut ctx_nr),
        Some(Status::Continue)
    );
    assert_eq!(
        request_header_back(ctx_nr.get_request().get_headers(), "x-request-id"),
        Some("corr-789")
    );
    let eng_only_exact: RequestIdEngine =
        RequestIdEngine::try_new(RequestIdConfig::default().with_excluded_paths(["/only-exact"]))
            .unwrap();
    let mut ctx_oe: Context = Context::default();
    ctx_oe.get_mut_request().set_path("/only-exact".to_owned());
    assert_eq!(
        eng_only_exact.handle_request_sync(&mut ctx_oe),
        Some(Status::Continue)
    );
    assert_eq!(
        RequestIdPlugin::get_decision(&ctx_oe),
        Some(RequestIdDecision::Skipped)
    );

    let mut handles: Vec<JoinHandle<()>> = Vec::with_capacity(4);
    for _ in 0..4usize {
        let eng_clone: RequestIdEngine = eng_trust.clone();
        handles.push(spawn(move || {
            for _ in 0..50usize {
                let mut c: Context = Context::default();
                c.get_mut_request().set_path("/work".to_owned());
                let _: Option<Status> = eng_clone.handle_request_sync(&mut c);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let snap: RequestIdMetricsSnapshot = eng_trust.snapshot();
    assert_eq!(snap.get_generated(), 201u64);
    assert_eq!(snap.get_propagated(), 2u64);
    assert_eq!(snap.get_invalid_replaced(), 1u64);
    assert_eq!(snap.get_skipped(), 3u64);
    assert_eq!(snap.get_echoed(), 0u64);
    assert_eq!(eng_set.snapshot().get_invalid_rejected(), 1u64);
    assert_eq!(eng_always.snapshot().get_echoed(), 1u64);
}

#[tokio::test]
async fn test_request_id_plugin_hooks_and_400_wire_responses() {
    assert!(RequestIdPlugin::get().is_none());
    assert_eq!(
        RequestIdPlugin::snapshot(),
        RequestIdMetricsSnapshot::default()
    );
    let mut pre_ctx: Context = Context::default();
    assert!(RequestIdPlugin::get_request_id(&pre_ctx).is_none());
    let _: Option<ArcAnySendSync> = pre_ctx.get_mut_attributes().insert(
        DEFAULT_ATTR_MAP_KEY.to_owned(),
        Arc::new("manual-id".to_owned()),
    );
    assert_eq!(RequestIdPlugin::get_request_id(&pre_ctx), Some("manual-id"));

    let (mut stream0, _client0): (Stream, TcpStream) = make_loopback_stream().await;
    let mut uninit_ctx: Context = Context::default();
    assert_eq!(
        RequestIdRequestHook::try_handle_sync(&mut stream0, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let req_h0: RequestIdRequestHook =
        RequestIdRequestHook::new(&mut stream0, &mut uninit_ctx).await;
    assert_eq!(
        req_h0.handle(&mut stream0, &mut uninit_ctx).await,
        Status::Continue
    );
    assert_eq!(
        RequestIdResponseHook::try_handle_sync(&mut stream0, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let resp_h0: RequestIdResponseHook =
        RequestIdResponseHook::new(&mut stream0, &mut uninit_ctx).await;
    assert_eq!(
        resp_h0.handle(&mut stream0, &mut uninit_ctx).await,
        Status::Continue
    );

    let cfg: RequestIdConfig = RequestIdConfig::default()
        .with_strategy(RequestIdStrategy::PrefixedBase62 {
            prefix: "req_".to_owned(),
            random_len: 20,
        })
        .with_trust_policy(RequestIdTrustPolicy::TrustValidOrReject400)
        .with_rejected_body("Bad X-Request-Id");
    let engine: &'static RequestIdEngine = RequestIdPlugin::init(cfg.clone()).unwrap();
    assert!(RequestIdPlugin::get().is_some());
    assert_eq!(
        RequestIdPlugin::init(cfg).err(),
        Some(RequestIdError::AlreadyInitialized)
    );

    let mut ok_ctx: Context = Context::default();
    ok_ctx.get_mut_request().set_path("/orders".to_owned());
    assert_eq!(
        RequestIdRequestHook::try_handle_sync(&mut stream0, &mut ok_ctx),
        Some(Status::Continue)
    );
    let generated_id: String = RequestIdPlugin::get_request_id(&ok_ctx).unwrap().to_owned();
    assert!(generated_id.starts_with("req_"));
    assert_eq!(generated_id.len(), 24usize);
    assert_eq!(
        RequestIdResponseHook::try_handle_sync(&mut stream0, &mut ok_ctx),
        Some(Status::Continue)
    );
    let resp_h1: RequestIdResponseHook =
        RequestIdResponseHook::new(&mut stream0, &mut ok_ctx).await;
    assert_eq!(
        resp_h1.handle(&mut stream0, &mut ok_ctx).await,
        Status::Continue
    );

    let mut direct_ok_ctx: Context = Context::default();
    direct_ok_ctx
        .get_mut_request()
        .set_path("/direct".to_owned());
    let req_h_ok: RequestIdRequestHook =
        RequestIdRequestHook::new(&mut stream0, &mut direct_ok_ctx).await;
    assert_eq!(
        req_h_ok.handle(&mut stream0, &mut direct_ok_ctx).await,
        Status::Continue
    );

    let (mut stream_400, mut client_400): (Stream, TcpStream) = make_loopback_stream().await;
    let mut bad_ctx: Context = Context::default();
    bad_ctx.get_mut_request().set_path("/orders".to_owned());
    set_req_header(bad_ctx.get_mut_request(), "x-request-id", "invalid\r\n");
    assert_eq!(
        RequestIdRequestHook::try_handle_sync(&mut stream_400, &mut bad_ctx),
        None
    );
    let req_h_bad: RequestIdRequestHook =
        RequestIdRequestHook::new(&mut stream_400, &mut bad_ctx).await;
    assert_eq!(
        req_h_bad.handle(&mut stream_400, &mut bad_ctx).await,
        Status::Reject
    );
    drop(stream_400);
    let mut wire_400_bytes: Vec<u8> = Vec::new();
    let _: usize = client_400.read_to_end(&mut wire_400_bytes).await.unwrap();
    let wire_400_str: &str = from_utf8(&wire_400_bytes).unwrap();
    assert!(wire_400_str.contains("400 Bad Request"));
    assert!(wire_400_str.contains("Bad X-Request-Id"));

    let (mut stream_head, mut client_head): (Stream, TcpStream) = make_loopback_stream().await;
    let mut head_bad_ctx: Context = Context::default();
    head_bad_ctx
        .get_mut_request()
        .set_method(Method::Head)
        .set_path("/orders".to_owned());
    set_req_header(head_bad_ctx.get_mut_request(), "x-request-id", "bad id");
    let req_h_head: RequestIdRequestHook =
        RequestIdRequestHook::new(&mut stream_head, &mut head_bad_ctx).await;
    assert_eq!(
        req_h_head.handle(&mut stream_head, &mut head_bad_ctx).await,
        Status::Reject
    );
    drop(stream_head);
    let mut wire_head_bytes: Vec<u8> = Vec::new();
    let _: usize = client_head.read_to_end(&mut wire_head_bytes).await.unwrap();
    let wire_head_str: &str = from_utf8(&wire_head_bytes).unwrap();
    assert!(wire_head_str.contains("400 Bad Request"));
    assert!(!wire_head_str.contains("Bad X-Request-Id"));

    let (mut stream_h2, _client_h2): (Stream, TcpStream) = make_loopback_stream().await;
    let mut h2_bad_ctx: Context = Context::default();
    h2_bad_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_path("/orders".to_owned());
    set_req_header(h2_bad_ctx.get_mut_request(), "x-request-id", "bad id");
    assert_eq!(
        RequestIdRequestHook::try_handle_sync(&mut stream_h2, &mut h2_bad_ctx),
        None
    );
    let req_h_h2: RequestIdRequestHook =
        RequestIdRequestHook::new(&mut stream_h2, &mut h2_bad_ctx).await;
    assert_eq!(
        req_h_h2.handle(&mut stream_h2, &mut h2_bad_ctx).await,
        Status::Reject
    );
    assert_eq!(
        h2_bad_ctx.get_response().get_status_code(),
        HttpStatus::BadRequest.code()
    );
    assert_eq!(
        RequestIdPlugin::snapshot().get_invalid_rejected(),
        engine.snapshot().get_invalid_rejected()
    );
    assert!(RequestIdPlugin::snapshot().get_invalid_rejected() >= 3u64);
}

#[test]
fn test_large_maps_and_long_id_response_echo_coverage() {
    let mut cfg: RequestIdConfig = RequestIdConfig::default();
    cfg.set_max_length(256)
        .set_strategy(RequestIdStrategy::PrefixedHex {
            prefix: "req_".to_owned(),
            random_len: 140,
        });
    let engine: RequestIdEngine = RequestIdEngine::try_new(cfg).unwrap();
    let mut ctx: Context = Context::default();
    for i in 0..20usize {
        set_req_header(ctx.get_mut_request(), &format!("x-extra-{i}"), "v");
        ctx.set_attribute(format!("attr-{i}"), i);
    }
    assert!(request_header_back(ctx.get_request().get_headers(), "x-missing").is_none());
    assert!(engine.get_request_id(&ctx).is_none());
    assert_eq!(engine.handle_request_sync(&mut ctx), Some(Status::Continue));
    assert!(engine.get_request_id(&ctx).is_some());
    assert_eq!(engine.handle_request_sync(&mut ctx), Some(Status::Continue));
    engine.handle_response_sync(&mut ctx);
    let echoed: String = ctx
        .get_response()
        .try_get_header_back(DEFAULT_RESPONSE_ID_HEADER)
        .unwrap();
    assert_eq!(echoed.len(), 144);
    assert!(
        request_header_back(ctx.get_request().get_headers(), DEFAULT_REQUEST_ID_HEADER).is_some()
    );

    let (_m_root, has_root): ([u64; 4], bool) = build_excluded_first_mask(&["/".to_owned()], &[]);
    assert!(has_root);
    assert!(excluded_mask_may_match("/anything", &[0u64; 4], true));
    assert!(!excluded_mask_may_match("/", &[0u64; 4], false));
    let many_excl: Vec<String> = (0..12usize).map(|i: usize| format!("/p{i}")).collect();
    let excl_eng: RequestIdEngine =
        RequestIdEngine::try_new(RequestIdConfig::default().with_excluded_paths(many_excl))
            .unwrap();
    let mut non_excl_req: Request = Request::default();
    non_excl_req.set_path("/users".to_owned());
    assert!(!excl_eng.inner.is_excluded(&non_excl_req));
    let mut same_byte_miss_req: Request = Request::default();
    same_byte_miss_req.set_path("/p-not-found".to_owned());
    assert!(!excl_eng.inner.is_excluded(&same_byte_miss_req));

    let mut ulid_st: RequestIdRngState = RequestIdRngState::seeded();
    ulid_st.ulid_last_ms = 5000;
    ulid_st.ulid_rand_lo = u64::MAX;
    ulid_st.ulid_rand_hi = 10;
    let mut id_buf: [MaybeUninit<u8>; STACK_ID_BUF_LEN] = [MaybeUninit::uninit(); STACK_ID_BUF_LEN];
    write_next_ulid_from_state(5000, &mut ulid_st, &mut id_buf);
    assert_eq!(ulid_st.ulid_rand_hi, 11);
    ulid_st.ulid_rand_lo = u64::MAX;
    ulid_st.ulid_rand_hi = ULID_RAND_HI_MASK;
    write_next_ulid_from_state(5000, &mut ulid_st, &mut id_buf);
    assert_eq!(ulid_st.ulid_last_ms, 5001);
    assert_eq!(ulid_st.ulid_rand_hi, 0);
    write_next_ulid_from_state(6000, &mut ulid_st, &mut id_buf);
    assert_eq!(ulid_st.ulid_last_ms, 6000);
    ulid_st.ulid_rand_lo = 1;
    write_next_ulid_from_state(6000, &mut ulid_st, &mut id_buf);
    assert_eq!(ulid_st.ulid_rand_lo, 2);

    let (l_b62, o_b62): (usize, Option<String>) = generate_request_id_into(
        &RequestIdStrategy::PrefixedBase62 {
            prefix: "p_".to_owned(),
            random_len: STACK_ID_BUF_LEN + 4,
        },
        &mut id_buf,
    );
    assert_eq!(l_b62, 0);
    assert!(o_b62.is_some());
    let (l_hex_s, o_hex_s): (usize, Option<String>) = generate_request_id_into(
        &RequestIdStrategy::PrefixedHex {
            prefix: "h_".to_owned(),
            random_len: 8,
        },
        &mut id_buf,
    );
    assert_eq!(l_hex_s, 10);
    assert!(o_hex_s.is_none());
    let (l_hex_l, o_hex_l): (usize, Option<String>) = generate_request_id_into(
        &RequestIdStrategy::PrefixedHex {
            prefix: "h_".to_owned(),
            random_len: STACK_ID_BUF_LEN + 4,
        },
        &mut id_buf,
    );
    assert_eq!(l_hex_l, 0);
    assert!(o_hex_l.is_some());
    let (l_cust, o_cust): (usize, Option<String>) = generate_request_id_into(
        &RequestIdStrategy::Custom(Arc::new(|| "custom-1".to_owned())),
        &mut id_buf,
    );
    assert_eq!(l_cust, 0);
    assert_eq!(o_cust.as_deref(), Some("custom-1"));

    let mut ctx_rej_long: Context = Context::default();
    let long_valid_id: String = "a".repeat(STACK_ID_BUF_LEN + 10);
    set_req_header(
        ctx_rej_long.get_mut_request(),
        DEFAULT_REQUEST_ID_HEADER,
        &long_valid_id,
    );
    let rej_eng: RequestIdEngine = RequestIdEngine::try_new(
        RequestIdConfig::default()
            .with_trust_policy(RequestIdTrustPolicy::TrustValidOrReject400)
            .with_length_bounds(1, STACK_ID_BUF_LEN + 32),
    )
    .unwrap();
    assert_eq!(
        rej_eng.handle_request_sync(&mut ctx_rej_long),
        Some(Status::Continue)
    );

    let mut reuse_ctx: Context = Context::default();
    store_id_and_decision_reuse(&mut reuse_ctx, "k", "same", RequestIdDecision::Generated);
    store_id_and_decision_reuse(&mut reuse_ctx, "k", "same", RequestIdDecision::Generated);
    store_id_and_decision_reuse(&mut reuse_ctx, "k", "diff", RequestIdDecision::Propagated);
    let shared_attr: ArcAnySendSync = Arc::clone(reuse_ctx.get_attributes().get("k").unwrap());
    store_id_and_decision_reuse(&mut reuse_ctx, "k", "next", RequestIdDecision::Generated);
    drop(shared_attr);
    reuse_ctx
        .get_mut_attributes()
        .insert("k".to_owned(), Arc::new(99u32));
    store_id_and_decision_reuse(&mut reuse_ctx, "k", "after", RequestIdDecision::Generated);

    let mut req_h: RequestHeaders = RequestHeaders::default();
    set_req_header_reuse(&mut req_h, "x-id", "v1");
    set_req_header_reuse(&mut req_h, "x-id", "v1");
    req_h.get_mut("x-id").unwrap().clear();
    set_req_header_reuse(&mut req_h, "x-id", "v2");
    for i in 0..20usize {
        set_req_header_reuse(&mut req_h, &format!("x-k-{i}"), "1");
    }
    set_req_header_reuse(&mut req_h, "x-id", "v3");

    let mut resp_h: ResponseHeaders = ResponseHeaders::default();
    set_resp_header_reuse(&mut resp_h, "x-id", "r1");
    set_resp_header_reuse(&mut resp_h, "x-id", "r1");
    resp_h.get_mut("x-id").unwrap().clear();
    set_resp_header_reuse(&mut resp_h, "x-id", "r2");
    for i in 0..20usize {
        set_resp_header_reuse(&mut resp_h, &format!("x-r-{i}"), "1");
    }
    set_resp_header_reuse(&mut resp_h, "x-id", "r3");

    assert!(!is_valid_request_id_bytes(b"ab!"));
    assert!(!is_valid_request_id_bytes(b"abcde!"));
    let mut rng_cov: RequestIdRngState = RequestIdRngState::seeded();
    let mut odd_buf: [MaybeUninit<u8>; 7] = [MaybeUninit::uninit(); 7];
    fill_random_base62(&mut odd_buf[..2], &mut rng_cov);
    fill_random_base62(&mut odd_buf[..3], &mut rng_cov);
    fill_random_base62(&mut odd_buf[..6], &mut rng_cov);
    fill_random_hex(&mut odd_buf[..1], &mut rng_cov);
    fill_random_hex(&mut odd_buf[..3], &mut rng_cov);

    let mut small_order_ctx: Context = Context::default();
    let _: Option<ArcAnySendSync> = small_order_ctx
        .get_mut_attributes()
        .insert(DECISION_ATTR_MAP_KEY.to_owned(), Arc::new(0u8));
    let _: Option<ArcAnySendSync> = small_order_ctx
        .get_mut_attributes()
        .insert("k_small".to_owned(), Arc::new("v0".to_owned()));
    store_id_and_decision_reuse(
        &mut small_order_ctx,
        "k_small",
        "v1",
        RequestIdDecision::Generated,
    );
    store_id_and_decision_reuse(
        &mut small_order_ctx,
        "k_small",
        "v1",
        RequestIdDecision::Generated,
    );
    let mut small_id_first: Context = Context::default();
    let _: Option<ArcAnySendSync> = small_id_first
        .get_mut_attributes()
        .insert("k_first".to_owned(), Arc::new("a".to_owned()));
    let _: Option<ArcAnySendSync> = small_id_first
        .get_mut_attributes()
        .insert(DECISION_ATTR_MAP_KEY.to_owned(), Arc::new(0u8));
    store_id_and_decision_reuse(
        &mut small_id_first,
        "k_first",
        "b",
        RequestIdDecision::Propagated,
    );

    let mut large_reuse_ctx: Context = Context::default();
    for i in 0..24usize {
        large_reuse_ctx.set_attribute(format!("pad-{i}"), i);
    }
    assert!(find_attr_ref(large_reuse_ctx.get_attributes(), "missing-key").is_none());
    store_id_and_decision_reuse(
        &mut large_reuse_ctx,
        "large_k",
        "v1",
        RequestIdDecision::Generated,
    );
    assert!(find_attr_ref(large_reuse_ctx.get_attributes(), "large_k").is_some());
    store_id_and_decision_reuse(
        &mut large_reuse_ctx,
        "large_k",
        "v1",
        RequestIdDecision::Generated,
    );
    store_id_and_decision_reuse(
        &mut large_reuse_ctx,
        "large_k",
        "v2",
        RequestIdDecision::Propagated,
    );
    let held_large: ArcAnySendSync =
        Arc::clone(large_reuse_ctx.get_attributes().get("large_k").unwrap());
    store_id_and_decision_reuse(
        &mut large_reuse_ctx,
        "large_k",
        "v3",
        RequestIdDecision::Generated,
    );
    drop(held_large);
    large_reuse_ctx
        .get_mut_attributes()
        .insert("large_k".to_owned(), Arc::new(123u32));
    store_id_and_decision_reuse(
        &mut large_reuse_ctx,
        "large_k",
        "v4",
        RequestIdDecision::Generated,
    );
    let skip_arc: &'static ArcAnySendSync =
        DECISION_SKIPPED.get_or_init(|| Arc::new(RequestIdDecision::Skipped));
    let gen_arc: &'static ArcAnySendSync =
        DECISION_GENERATED.get_or_init(|| Arc::new(RequestIdDecision::Generated));
    set_attr_reuse_ref(&mut large_reuse_ctx, "marker_k", skip_arc);
    set_attr_reuse_ref(&mut large_reuse_ctx, "marker_k", skip_arc);
    set_attr_reuse_ref(&mut large_reuse_ctx, "marker_k", gen_arc);

    let mut small_sl_ctx: Context = Context::default();
    small_sl_ctx
        .get_mut_attributes()
        .insert("z".repeat(DECISION_ATTR_MAP_KEY.len()), Arc::new(1u8));
    small_sl_ctx
        .get_mut_attributes()
        .insert("k_sl".to_owned(), Arc::new("v0".to_owned()));
    assert!(find_attr_ref(small_sl_ctx.get_attributes(), DECISION_ATTR_MAP_KEY).is_none());
    store_id_and_decision_reuse(
        &mut small_sl_ctx,
        "k_sl",
        "v1",
        RequestIdDecision::Generated,
    );
    let mut small_sl_id_miss: Context = Context::default();
    small_sl_id_miss
        .get_mut_attributes()
        .insert("zzzz".to_owned(), Arc::new("x".to_owned()));
    store_id_and_decision_reuse(
        &mut small_sl_id_miss,
        "k_sl",
        "v1",
        RequestIdDecision::Generated,
    );
    for pad in 0..8usize {
        let mut ord_ctx: Context = Context::default();
        for p in 0..pad {
            ord_ctx.set_attribute(format!("pad{p}"), p);
        }
        ord_ctx
            .get_mut_attributes()
            .insert("k_ord".to_owned(), Arc::new("v".to_owned()));
        ord_ctx
            .get_mut_attributes()
            .insert(DECISION_ATTR_MAP_KEY.to_owned(), Arc::clone(skip_arc));
        store_id_and_decision_reuse(&mut ord_ctx, "k_ord", "v", RequestIdDecision::Skipped);
    }
    let mut small_reuse_attr: Context = Context::default();
    small_reuse_attr
        .get_mut_attributes()
        .insert("z_same".to_owned(), Arc::new(1u8));
    set_attr_reuse_ref(&mut small_reuse_attr, "k_same", skip_arc);
    set_attr_reuse_ref(&mut small_reuse_attr, "k_same", skip_arc);
    set_attr_reuse_ref(&mut small_reuse_attr, "k_same", gen_arc);
}
