use super::*;

struct AsyncOnlyIntrospector {
    tokens: HashMapXxHash3_64<String, OAuth2IntrospectionRecord>,
    fail_on_token: Option<String>,
    calls: Arc<AtomicU64>,
}

impl TokenIntrospector for AsyncOnlyIntrospector {
    fn introspect<'a>(&'a self, token: &'a str) -> IntrospectFuture<'a> {
        let _: u64 = self.calls.fetch_add(1, Ordering::Relaxed);
        let should_fail: bool = self
            .fail_on_token
            .as_deref()
            .is_some_and(|bad: &str| bad == token);
        let record: Option<OAuth2IntrospectionRecord> = self.tokens.get(token).cloned();
        Box::pin(async move {
            if should_fail {
                Err("backend unavailable".to_owned())
            } else {
                Ok(record)
            }
        })
    }
}

fn make_ctx(method: Method, path: &str) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_method(method);
    ctx.get_mut_request().set_path(path.to_owned());
    ctx.get_mut_request().set_version(HttpVersion::Http1_1);
    ctx
}

fn put_header(ctx: &mut Context, key: &str, value: &str) {
    let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(key.to_owned(), vals);
}

fn put_query(ctx: &mut Context, key: &str, value: &str) {
    let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_querys()
        .insert(key.to_owned(), vals);
}

async fn make_connected_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client,
    )
}

#[test]
fn test_validators_helpers_and_pkce_rfc7636() {
    assert!(!is_valid_bearer_token(b""));
    assert!(is_valid_bearer_token(b"short_tok-1.2~+/="));
    assert!(is_valid_bearer_token(
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/="
    ));
    assert!(!is_valid_bearer_token(b"bad token with spaces"));
    assert!(!is_valid_bearer_token(b"short bad"));
    assert!(!is_valid_bearer_token(b"0123456789abcdef\n"));
    let oversize: Vec<u8> = vec![b'a'; MAX_BEARER_TOKEN_LEN + 1];
    assert!(!is_valid_bearer_token(&oversize));

    assert!(extract_bearer_from_header("Basic abcdef").is_none());
    assert!(extract_bearer_from_header("short").is_none());
    assert_eq!(
        extract_bearer_from_header("Bearer   valid_token_0123456789  "),
        Some(Ok("valid_token_0123456789"))
    );
    assert_eq!(
        extract_bearer_from_header("bearer short123"),
        Some(Ok("short123"))
    );
    assert_eq!(
        extract_bearer_from_header("Bearer "),
        Some(Err(OAuth2RejectReason::InvalidTokenFormat))
    );
    assert_eq!(
        extract_bearer_from_header("Bearer bad token"),
        Some(Err(OAuth2RejectReason::InvalidTokenFormat))
    );

    assert_eq!(
        extract_token_from_form(b"foo=bar&noval&access_token=form_tok_0123456789&z=1"),
        Some(Ok("form_tok_0123456789"))
    );
    assert_eq!(
        extract_token_from_form(b"access_token=bad%20token"),
        Some(Err(OAuth2RejectReason::InvalidTokenFormat))
    );
    assert!(extract_token_from_form(b"foo=bar").is_none());
    assert!(extract_token_from_form(&[0xFF, 0xFE]).is_none());

    assert_eq!(method_bit(&Method::Get), METHOD_MASK_GET);
    assert_eq!(method_bit(&Method::Post), METHOD_MASK_POST);
    assert_eq!(method_bit(&Method::Put), METHOD_MASK_PUT);
    assert_eq!(method_bit(&Method::Delete), METHOD_MASK_DELETE);
    assert_eq!(method_bit(&Method::Patch), METHOD_MASK_PATCH);
    assert_eq!(method_bit(&Method::Head), METHOD_MASK_HEAD);
    assert_eq!(method_bit(&Method::Options), METHOD_MASK_OPTIONS);
    assert_eq!(method_bit(&Method::Connect), METHOD_MASK_CONNECT);
    assert_eq!(method_bit(&Method::Trace), METHOD_MASK_TRACE);
    assert_eq!(
        method_bit(&Method::Unknown("CUSTOM".to_owned())),
        METHOD_MASK_OTHER
    );

    assert!(segment_prefix_matches("/api/v1", "/"));
    assert!(segment_prefix_matches("/api", "/api"));
    assert!(segment_prefix_matches("/api/v1", "/api"));
    assert!(!segment_prefix_matches("/apiv2", "/api"));
    assert!(!segment_prefix_matches("/other", "/api"));

    assert_eq!(normalize_prefix("/").unwrap(), "/");
    assert_eq!(normalize_prefix("/api/").unwrap(), "/api");
    assert_eq!(normalize_prefix("/api").unwrap(), "/api");
    assert!(normalize_prefix("api").is_err());

    assert!(is_valid_realm("api-realm"));
    assert!(!is_valid_realm(""));
    assert!(!is_valid_realm("bad\"realm"));
    assert!(!is_valid_realm("bad\\realm"));
    assert!(!is_valid_realm("bad\nrealm"));

    assert!(is_valid_scope_token("read:users"));
    assert!(!is_valid_scope_token(""));
    assert!(!is_valid_scope_token("bad scope"));
    assert!(!is_valid_scope_token("bad\"scope"));

    assert!(constant_time_eq(b"abc", b"abc"));
    assert!(!constant_time_eq(b"abc", b"abd"));
    assert!(!constant_time_eq(b"abc", b"ab"));

    let verifier: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let expected_s256: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    assert!(PkceVerifier::is_valid_verifier(verifier));
    assert!(!PkceVerifier::is_valid_verifier("too_short"));
    assert!(!PkceVerifier::is_valid_verifier(
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjX+"
    ));
    assert_eq!(PkceVerifier::derive_s256_challenge(verifier), expected_s256);
    assert!(PkceVerifier::verify(
        verifier,
        expected_s256,
        PkceMethod::S256
    ));
    assert!(!PkceVerifier::verify(
        verifier,
        "wrong_length",
        PkceMethod::S256
    ));
    assert!(!PkceVerifier::verify(
        verifier,
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN",
        PkceMethod::S256
    ));
    assert!(!PkceVerifier::verify(
        "short",
        expected_s256,
        PkceMethod::S256
    ));
    assert!(PkceVerifier::verify(verifier, verifier, PkceMethod::Plain));
    assert!(!PkceVerifier::verify(
        verifier,
        expected_s256,
        PkceMethod::Plain
    ));
    assert_eq!(PkceMethod::S256.as_str(), "S256");
    assert_eq!(PkceMethod::Plain.as_str(), "plain");

    assert_eq!(OAuth2RejectReason::MissingToken.as_str(), "missing_token");
    assert_eq!(
        OAuth2RejectReason::InvalidTokenFormat.as_str(),
        "invalid_token_format"
    );
    assert_eq!(OAuth2RejectReason::InvalidToken.as_str(), "invalid_token");
    assert_eq!(OAuth2RejectReason::ExpiredToken.as_str(), "expired_token");
    assert_eq!(OAuth2RejectReason::InactiveToken.as_str(), "inactive_token");
    assert_eq!(OAuth2RejectReason::InvalidIssuer.as_str(), "invalid_issuer");
    assert_eq!(
        OAuth2RejectReason::InvalidAudience.as_str(),
        "invalid_audience"
    );
    assert_eq!(
        OAuth2RejectReason::InsufficientScope.as_str(),
        "insufficient_scope"
    );
    assert_eq!(
        OAuth2RejectReason::IntrospectorError.as_str(),
        "introspector_error"
    );

    assert!(OAuth2Error::InvalidRealm.to_string().contains("realm"));
    assert!(
        OAuth2Error::InvalidPath("bad".to_owned())
            .to_string()
            .contains("bad")
    );
    assert!(
        OAuth2Error::InvalidScope("x y".to_owned())
            .to_string()
            .contains("x y")
    );
    assert!(OAuth2Error::TooManyScopes.to_string().contains("128"));
    assert!(
        OAuth2Error::InvalidCacheCapacity
            .to_string()
            .contains("zero")
    );
    assert!(
        OAuth2Error::AlreadyInitialized
            .to_string()
            .contains("initialized")
    );
}

#[test]
fn test_config_validation_errors_and_large_sets() {
    let intro: StaticTokenIntrospector = StaticTokenIntrospector::new();
    assert_eq!(
        OAuth2Engine::new(OAuth2Config::default().with_realm(""), intro.clone()).err(),
        Some(OAuth2Error::InvalidRealm)
    );
    assert_eq!(
        OAuth2Engine::new(
            OAuth2Config::default().with_max_cache_entries(0),
            intro.clone()
        )
        .err(),
        Some(OAuth2Error::InvalidCacheCapacity)
    );
    assert_eq!(
        OAuth2Engine::new(
            OAuth2Config::default().with_exempt_path("no-slash"),
            intro.clone()
        )
        .err(),
        Some(OAuth2Error::InvalidPath("no-slash".to_owned()))
    );
    assert_eq!(
        OAuth2Engine::new(
            OAuth2Config::default().with_exempt_prefix("no-slash"),
            intro.clone()
        )
        .err(),
        Some(OAuth2Error::InvalidPath("no-slash".to_owned()))
    );
    assert_eq!(
        OAuth2Engine::new(
            OAuth2Config::default()
                .with_scope_rule(OAuth2ScopeRule::require_all(["read"]).with_exact_path("bad")),
            intro.clone()
        )
        .err(),
        Some(OAuth2Error::InvalidPath("bad".to_owned()))
    );
    assert_eq!(
        OAuth2Engine::new(
            OAuth2Config::default()
                .with_scope_rule(OAuth2ScopeRule::require_all(["read"]).with_path_prefix("bad")),
            intro.clone()
        )
        .err(),
        Some(OAuth2Error::InvalidPath("bad".to_owned()))
    );
    assert_eq!(
        OAuth2Engine::new(
            OAuth2Config::default()
                .with_scope_rule(OAuth2ScopeRule::require_all(["read"]).with_exclude_prefix("bad")),
            intro.clone()
        )
        .err(),
        Some(OAuth2Error::InvalidPath("bad".to_owned()))
    );
    assert_eq!(
        OAuth2Engine::new(
            OAuth2Config::default().with_scope_rule(OAuth2ScopeRule::require_all(["bad scope"])),
            intro.clone()
        )
        .err(),
        Some(OAuth2Error::InvalidScope("bad scope".to_owned()))
    );

    let mut too_many_cfg: OAuth2Config = OAuth2Config::default();
    let scopes: Vec<String> = (0..=MAX_BITMASK_SCOPES)
        .map(|i: usize| format!("scope_{i}"))
        .collect();
    too_many_cfg = too_many_cfg.with_scope_rule(OAuth2ScopeRule::require_all(scopes));
    assert_eq!(
        OAuth2Engine::new(too_many_cfg, intro.clone()).err(),
        Some(OAuth2Error::TooManyScopes)
    );

    let mut large_cfg: OAuth2Config = OAuth2Config::default();
    let mut rule: OAuth2ScopeRule = OAuth2ScopeRule::require_all(["s1", "s1"]);
    for i in 0..10usize {
        large_cfg = large_cfg.with_exempt_path(format!("/pub/{i}"));
        rule = rule.with_exact_path(format!("/priv/{i}"));
    }
    large_cfg = large_cfg.with_scope_rule(rule);
    let large_intro: StaticTokenIntrospector = StaticTokenIntrospector::new()
        .with_token(
            "large_set_tok_0123456789",
            OAuth2IntrospectionRecord::active("u-large").with_scope("s1"),
        )
        .with_token(
            "large_set_noscope_012345",
            OAuth2IntrospectionRecord::active("u-noscope"),
        );
    let engine: OAuth2Engine = OAuth2Engine::new(large_cfg, large_intro).unwrap();
    assert!(engine.scope_bit("s1").is_some());
    assert!(engine.scope_bit("missing").is_none());

    let mut ctx_pub: Context = make_ctx(Method::Get, "/pub/5");
    let out_pub: OAuth2Outcome = engine.try_authorize_sync(&mut ctx_pub).unwrap();
    assert!(out_pub.get_allowed());
    assert!(out_pub.get_bypassed());

    let mut ctx_priv_hit: Context = make_ctx(Method::Get, "/priv/3");
    put_header(
        &mut ctx_priv_hit,
        AUTHORIZATION,
        "Bearer large_set_tok_0123456789",
    );
    assert!(
        engine
            .try_authorize_sync(&mut ctx_priv_hit)
            .unwrap()
            .get_allowed()
    );

    let mut ctx_priv_other: Context = make_ctx(Method::Get, "/priv/99");
    put_header(
        &mut ctx_priv_other,
        AUTHORIZATION,
        "Bearer large_set_noscope_012345",
    );
    assert!(
        engine
            .try_authorize_sync(&mut ctx_priv_other)
            .unwrap()
            .get_allowed()
    );

    let mut ctx_miss: Context = make_ctx(Method::Get, "/priv/3");
    let out_miss: OAuth2Outcome = engine.try_authorize_sync(&mut ctx_miss).unwrap();
    assert!(!out_miss.get_allowed());
    assert_eq!(
        out_miss.get_reject_reason(),
        Some(OAuth2RejectReason::MissingToken)
    );
}

#[test]
fn test_sync_engine_scopes_claims_forwarding_and_sources() {
    let future_exp: u64 = current_unix_secs() + 3600;
    let past_exp: u64 = 1;
    let mut empty_type_rec: OAuth2IntrospectionRecord =
        OAuth2IntrospectionRecord::active("u-empty")
            .with_issuer("https://idp.example")
            .with_audience("orders-api")
            .with_scope("read:orders");
    empty_type_rec.set_token_type(String::new());

    let intro: StaticTokenIntrospector = StaticTokenIntrospector::new()
        .with_token(
            "tok_admin_0123456789abcdef",
            OAuth2IntrospectionRecord::active("user-admin")
                .with_client_id("cli-1")
                .with_issuer("https://idp.example")
                .with_audience("orders-api")
                .with_tenant("acme")
                .with_scope_str("read:orders write:orders extra:unregistered")
                .with_exp(future_exp),
        )
        .with_token(
            "tok_reader_0123456789abcdef",
            OAuth2IntrospectionRecord::active("user-reader")
                .with_issuer("https://idp.example")
                .with_audience("orders-api")
                .with_scope("read:orders"),
        )
        .with_token(
            "tok_inactive_0123456789",
            OAuth2IntrospectionRecord::inactive(),
        )
        .with_token(
            "tok_expired_0123456789",
            OAuth2IntrospectionRecord::active("u-exp")
                .with_issuer("https://idp.example")
                .with_audience("orders-api")
                .with_exp(past_exp),
        )
        .with_token(
            "tok_bad_iss_0123456789",
            OAuth2IntrospectionRecord::active("u-iss")
                .with_issuer("https://other.example")
                .with_audience("orders-api"),
        )
        .with_token(
            "tok_bad_aud_0123456789",
            OAuth2IntrospectionRecord::active("u-aud")
                .with_issuer("https://idp.example")
                .with_audience("other-api"),
        )
        .with_token("tok_empty_type_01234567", empty_type_rec);

    let cfg: OAuth2Config = OAuth2Config::default()
        .with_realm("orders")
        .with_allow_query_token(true)
        .with_allow_form_token(true)
        .with_required_issuer("https://idp.example")
        .with_required_audience("orders-api")
        .with_forward_headers(true)
        .with_clock_skew_secs(15)
        .with_exempt_path("/healthz")
        .with_exempt_prefix("/public")
        .with_scope_rule(
            OAuth2ScopeRule::require_all(["read:orders", "write:orders"])
                .with_path_prefix("/api/orders")
                .with_exclude_prefix("/api/orders/public")
                .with_methods_mask(METHOD_MASK_POST),
        )
        .with_scope_rule(
            OAuth2ScopeRule::require_any(["read:orders", "admin:all"])
                .with_exact_path("/api/summary"),
        )
        .with_scope_rule(OAuth2ScopeRule::require_all(Vec::<String>::new()));

    let engine: OAuth2Engine = OAuth2Engine::new(cfg, intro).unwrap();

    let mut ctx_ex_exact: Context = make_ctx(Method::Get, "/healthz");
    assert!(
        engine
            .try_authorize_sync(&mut ctx_ex_exact)
            .unwrap()
            .get_bypassed()
    );

    let mut ctx_ex: Context = make_ctx(Method::Get, "/public/docs");
    assert!(
        engine
            .try_authorize_sync(&mut ctx_ex)
            .unwrap()
            .get_bypassed()
    );

    let mut ctx_ok: Context = make_ctx(Method::Post, "/api/orders/1");
    put_header(
        &mut ctx_ok,
        AUTHORIZATION,
        "Bearer tok_admin_0123456789abcdef",
    );
    let out1: OAuth2Outcome = engine.try_authorize_sync(&mut ctx_ok).unwrap();
    assert!(out1.get_allowed());
    assert!(!out1.get_cache_hit());
    let principal: OAuth2Principal = OAuth2Plugin::get_principal(&ctx_ok).unwrap();
    assert_eq!(principal.get_subject(), "user-admin");
    assert!(principal.has_scope("write:orders"));
    assert!(!principal.has_scope("missing"));
    assert!(principal.satisfies_mask(0, ScopeMatchPolicy::All));
    assert_eq!(
        ctx_ok
            .get_request()
            .try_get_header_front(HEADER_OAUTH2_SUBJECT),
        Some("user-admin".to_owned())
    );
    assert_eq!(
        ctx_ok
            .get_request()
            .try_get_header_front(HEADER_OAUTH2_CLIENT_ID),
        Some("cli-1".to_owned())
    );
    assert_eq!(
        ctx_ok
            .get_request()
            .try_get_header_front(HEADER_OAUTH2_TENANT),
        Some("acme".to_owned())
    );

    let mut ctx_cached: Context = make_ctx(Method::Get, "/api/summary");
    put_query(
        &mut ctx_cached,
        "access_token",
        "tok_admin_0123456789abcdef",
    );
    let out2: OAuth2Outcome = engine.try_authorize_sync(&mut ctx_cached).unwrap();
    assert!(out2.get_allowed());
    assert!(out2.get_cache_hit());
    assert_eq!(
        out2.get_principal().unwrap().get_source(),
        TokenSource::Query
    );

    let mut ctx_bad_q: Context = make_ctx(Method::Get, "/api/summary");
    put_query(&mut ctx_bad_q, "access_token", "bad token");
    assert_eq!(
        engine
            .try_authorize_sync(&mut ctx_bad_q)
            .unwrap()
            .get_reject_reason(),
        Some(OAuth2RejectReason::InvalidTokenFormat)
    );

    let mut ctx_basic: Context = make_ctx(Method::Get, "/api/summary");
    put_header(&mut ctx_basic, AUTHORIZATION, "Basic dXNlcjpwYXNz");
    assert_eq!(
        engine
            .try_authorize_sync(&mut ctx_basic)
            .unwrap()
            .get_reject_reason(),
        Some(OAuth2RejectReason::MissingToken)
    );

    let mut ctx_form_short_ct: Context = make_ctx(Method::Post, "/api/orders/public/info");
    put_header(&mut ctx_form_short_ct, CONTENT_TYPE, "text/plain");
    assert_eq!(
        engine
            .try_authorize_sync(&mut ctx_form_short_ct)
            .unwrap()
            .get_reject_reason(),
        Some(OAuth2RejectReason::MissingToken)
    );

    let mut ctx_form_other_ct: Context = make_ctx(Method::Post, "/api/orders/public/info");
    put_header(
        &mut ctx_form_other_ct,
        CONTENT_TYPE,
        "application/octet-stream; charset=utf-8",
    );
    assert_eq!(
        engine
            .try_authorize_sync(&mut ctx_form_other_ct)
            .unwrap()
            .get_reject_reason(),
        Some(OAuth2RejectReason::MissingToken)
    );

    let mut ctx_form_no_tok: Context = make_ctx(Method::Post, "/api/orders/public/info");
    put_header(
        &mut ctx_form_no_tok,
        CONTENT_TYPE,
        "application/x-www-form-urlencoded",
    );
    ctx_form_no_tok
        .get_mut_request()
        .set_body(b"foo=bar".to_vec());
    assert_eq!(
        engine
            .try_authorize_sync(&mut ctx_form_no_tok)
            .unwrap()
            .get_reject_reason(),
        Some(OAuth2RejectReason::MissingToken)
    );

    let mut ctx_form: Context = make_ctx(Method::Post, "/api/orders/public/info");
    put_header(
        &mut ctx_form,
        CONTENT_TYPE,
        "application/x-www-form-urlencoded; charset=utf-8",
    );
    ctx_form
        .get_mut_request()
        .set_body(b"access_token=tok_empty_type_01234567".to_vec());
    let out_form: OAuth2Outcome = engine.try_authorize_sync(&mut ctx_form).unwrap();
    assert!(out_form.get_allowed());
    assert_eq!(
        out_form.get_principal().unwrap().get_source(),
        TokenSource::Form
    );

    let mut ctx_forbid: Context = make_ctx(Method::Post, "/api/orders/2");
    put_header(
        &mut ctx_forbid,
        AUTHORIZATION,
        "Bearer tok_reader_0123456789abcdef",
    );
    let out_forbid_miss: OAuth2Outcome = engine.try_authorize_sync(&mut ctx_forbid).unwrap();
    assert!(!out_forbid_miss.get_allowed());
    assert_eq!(
        out_forbid_miss.get_reject_reason(),
        Some(OAuth2RejectReason::InsufficientScope)
    );
    let out_forbid_hit: OAuth2Outcome = engine.try_authorize_sync(&mut ctx_forbid).unwrap();
    assert!(out_forbid_hit.get_cache_hit());
    assert_eq!(
        out_forbid_hit.get_reject_reason(),
        Some(OAuth2RejectReason::InsufficientScope)
    );

    for (tok, expected_reason) in [
        ("tok_inactive_0123456789", OAuth2RejectReason::InactiveToken),
        ("tok_expired_0123456789", OAuth2RejectReason::ExpiredToken),
        ("tok_bad_iss_0123456789", OAuth2RejectReason::InvalidIssuer),
        (
            "tok_bad_aud_0123456789",
            OAuth2RejectReason::InvalidAudience,
        ),
        ("tok_unknown_0123456789", OAuth2RejectReason::InvalidToken),
    ] {
        let mut ctx_bad: Context = make_ctx(Method::Get, "/api/summary");
        put_header(&mut ctx_bad, AUTHORIZATION, &format!("Bearer {tok}"));
        let first: OAuth2Outcome = engine.try_authorize_sync(&mut ctx_bad).unwrap();
        assert_eq!(first.get_reject_reason(), Some(expected_reason));
        let second: OAuth2Outcome = engine.try_authorize_sync(&mut ctx_bad).unwrap();
        assert!(second.get_cache_hit());
        assert_eq!(second.get_reject_reason(), Some(expected_reason));
    }

    assert!(engine.revoke_token("tok_admin_0123456789abcdef"));
    assert!(!engine.revoke_token("tok_admin_0123456789abcdef"));
    engine.clear_cache();
    engine.clear_cache();

    let snap: OAuth2MetricsSnapshot = engine.metrics();
    assert!(snap.get_allowed() >= 3);
    assert_eq!(snap.get_bypassed(), 2);
    assert!(snap.get_rejected_unauthorized() >= 11);
    assert_eq!(snap.get_rejected_forbidden(), 2);
    assert!(snap.get_cache_hits() >= 7);
    assert!(snap.get_cache_misses() >= 8);
    assert!(snap.get_cache_evictions() >= 2);
}

#[test]
fn test_async_introspector_cache_eviction_monitor_and_wire_rejections() {
    let rt: Runtime = Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let mut map: HashMapXxHash3_64<String, OAuth2IntrospectionRecord> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        for i in 0..80usize {
            let tok: String = format!("evict_tok_{i:04}_0123456789");
            let _: Option<OAuth2IntrospectionRecord> = map.insert(
                tok,
                OAuth2IntrospectionRecord::active(format!("user-{i}")).with_scope("read:data"),
            );
        }
        let calls: Arc<AtomicU64> = Arc::new(AtomicU64::new(0));
        let intro: AsyncOnlyIntrospector = AsyncOnlyIntrospector {
            tokens: map,
            fail_on_token: Some("tok_err_0123456789".to_owned()),
            calls: calls.clone(),
        };
        let cfg: OAuth2Config = OAuth2Config::default()
            .with_realm("async-api")
            .with_cache_ttl_secs(60)
            .with_negative_cache_ttl_secs(10)
            .with_max_cache_entries(32)
            .with_scope_rule(
                OAuth2ScopeRule::require_all(["write:data"]).with_exact_path("/write"),
            );
        let engine: OAuth2Engine = OAuth2Engine::new(cfg, intro).unwrap();

        let mut ctx_async: Context = make_ctx(Method::Get, "/read");
        put_header(
            &mut ctx_async,
            AUTHORIZATION,
            "Bearer evict_tok_0000_0123456789",
        );
        assert!(engine.try_authorize_sync(&mut ctx_async).is_none());
        let res1: OAuth2Outcome = engine.authorize_request(&mut ctx_async).await;
        assert!(res1.get_allowed());
        assert!(!res1.get_cache_hit());
        let res2: OAuth2Outcome = engine.authorize_request(&mut ctx_async).await;
        assert!(res2.get_allowed());
        assert!(res2.get_cache_hit());
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        for i in 1..80usize {
            let mut c: Context = make_ctx(Method::Get, "/read");
            put_header(
                &mut c,
                AUTHORIZATION,
                &format!("Bearer evict_tok_{i:04}_0123456789"),
            );
            assert!(engine.authorize_request(&mut c).await.get_allowed());
        }
        assert!(engine.metrics().get_cache_evictions() > 0);

        let mut ctx_err: Context = make_ctx(Method::Get, "/read");
        put_header(&mut ctx_err, AUTHORIZATION, "Bearer tok_err_0123456789");
        let err_out: OAuth2Outcome = engine.authorize_request(&mut ctx_err).await;
        assert!(!err_out.get_allowed());
        assert_eq!(
            err_out.get_reject_reason(),
            Some(OAuth2RejectReason::IntrospectorError)
        );

        let mut ctx_neg_evict: Context = make_ctx(Method::Get, "/read");
        for i in 0..80usize {
            put_header(
                &mut ctx_neg_evict,
                AUTHORIZATION,
                &format!("Bearer unknown_neg_{i:04}_0123456789"),
            );
            let neg_out: OAuth2Outcome = engine.authorize_request(&mut ctx_neg_evict).await;
            assert_eq!(
                neg_out.get_reject_reason(),
                Some(OAuth2RejectReason::InvalidToken)
            );
        }

        let shard: CacheShard = CacheShard::new();
        let _: u64 = shard.insert_bounded(
            "expired_key".to_owned(),
            CacheEntry {
                state: Err(OAuth2RejectReason::InvalidToken),
                expires_at_unix: 1,
                referenced: false,
            },
            1,
            100,
        );
        assert!(shard.get_valid("expired_key", 100).is_none());
        let ev_expired: u64 = shard.insert_bounded(
            "fresh_key".to_owned(),
            CacheEntry {
                state: Err(OAuth2RejectReason::InvalidToken),
                expires_at_unix: 200,
                referenced: false,
            },
            1,
            100,
        );
        assert_eq!(ev_expired, 1);
        let ev_unreferenced: u64 = shard.insert_bounded(
            "third_key".to_owned(),
            CacheEntry {
                state: Err(OAuth2RejectReason::InvalidToken),
                expires_at_unix: 200,
                referenced: true,
            },
            1,
            100,
        );
        assert_eq!(ev_unreferenced, 1);
        let ev_replace_existing: u64 = shard.insert_bounded(
            "third_key".to_owned(),
            CacheEntry {
                state: Err(OAuth2RejectReason::InvalidToken),
                expires_at_unix: 250,
                referenced: true,
            },
            1,
            100,
        );
        assert_eq!(ev_replace_existing, 0);
        let shard2: CacheShard = CacheShard::new();
        let _: u64 = shard2.insert_bounded(
            "k1".to_owned(),
            CacheEntry {
                state: Err(OAuth2RejectReason::InvalidToken),
                expires_at_unix: 250,
                referenced: true,
            },
            2,
            100,
        );
        let _: u64 = shard2.insert_bounded(
            "k2".to_owned(),
            CacheEntry {
                state: Err(OAuth2RejectReason::InvalidToken),
                expires_at_unix: 250,
                referenced: true,
            },
            2,
            100,
        );
        let ev_two: u64 = shard2.insert_bounded(
            "k3".to_owned(),
            CacheEntry {
                state: Err(OAuth2RejectReason::InvalidToken),
                expires_at_unix: 250,
                referenced: true,
            },
            2,
            100,
        );
        assert_eq!(ev_two, 1);

        let (mut stream_401, mut client_401): (Stream, TcpStream) = make_connected_pair().await;
        let mut ctx_401: Context = make_ctx(Method::Get, "/read");
        engine
            .send_rejection(
                &mut stream_401,
                &mut ctx_401,
                OAuth2RejectReason::MissingToken,
            )
            .await
            .unwrap();
        drop(stream_401);
        let mut buf_401: Vec<u8> = Vec::new();
        let _: usize = client_401.read_to_end(&mut buf_401).await.unwrap();
        let text_401: String = String::from_utf8_lossy(&buf_401).into_owned();
        assert!(text_401.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
        assert!(text_401.contains("error=\"invalid_token\""));

        let (mut stream_bad, mut client_bad): (Stream, TcpStream) = make_connected_pair().await;
        let mut ctx_bad: Context = make_ctx(Method::Get, "/read");
        engine
            .send_rejection(
                &mut stream_bad,
                &mut ctx_bad,
                OAuth2RejectReason::InvalidTokenFormat,
            )
            .await
            .unwrap();
        drop(stream_bad);
        let mut buf_bad: Vec<u8> = Vec::new();
        let _: usize = client_bad.read_to_end(&mut buf_bad).await.unwrap();
        let text_bad: String = String::from_utf8_lossy(&buf_bad).into_owned();
        assert!(text_bad.contains("error=\"invalid_request\""));

        let (mut stream_403, mut client_403): (Stream, TcpStream) = make_connected_pair().await;
        let mut ctx_403: Context = make_ctx(Method::Get, "/write");
        engine
            .send_rejection(
                &mut stream_403,
                &mut ctx_403,
                OAuth2RejectReason::InsufficientScope,
            )
            .await
            .unwrap();
        drop(stream_403);
        let mut buf_403: Vec<u8> = Vec::new();
        let _: usize = client_403.read_to_end(&mut buf_403).await.unwrap();
        let text_403: String = String::from_utf8_lossy(&buf_403).into_owned();
        assert!(text_403.starts_with("HTTP/1.1 403 Forbidden\r\n"));
        assert!(text_403.contains("scope=\"write:data\""));

        let (mut stream_403_unmatched, mut client_403_unmatched): (Stream, TcpStream) =
            make_connected_pair().await;
        let mut ctx_403_unmatched: Context = make_ctx(Method::Get, "/unmatched");
        engine
            .send_rejection(
                &mut stream_403_unmatched,
                &mut ctx_403_unmatched,
                OAuth2RejectReason::InsufficientScope,
            )
            .await
            .unwrap();
        drop(stream_403_unmatched);
        let mut buf_403_unmatched: Vec<u8> = Vec::new();
        let _: usize = client_403_unmatched
            .read_to_end(&mut buf_403_unmatched)
            .await
            .unwrap();
        assert_eq!(ctx_403_unmatched.get_response().get_status_code(), 403);

        let (mut stream_h2_401, mut client_h2_401): (Stream, TcpStream) =
            make_connected_pair().await;
        let mut ctx_h2_401: Context = make_ctx(Method::Get, "/read");
        ctx_h2_401.get_mut_request().set_version(HttpVersion::Http2);
        engine
            .send_rejection(
                &mut stream_h2_401,
                &mut ctx_h2_401,
                OAuth2RejectReason::InvalidTokenFormat,
            )
            .await
            .unwrap();
        drop(stream_h2_401);
        let mut buf_h2: Vec<u8> = Vec::new();
        let _: usize = client_h2_401.read_to_end(&mut buf_h2).await.unwrap();
        assert_eq!(ctx_h2_401.get_response().get_status_code(), 401);

        let (mut stream_h2_tok, mut client_h2_tok): (Stream, TcpStream) =
            make_connected_pair().await;
        let mut ctx_h2_tok: Context = make_ctx(Method::Get, "/read");
        ctx_h2_tok.get_mut_request().set_version(HttpVersion::Http3);
        engine
            .send_rejection(
                &mut stream_h2_tok,
                &mut ctx_h2_tok,
                OAuth2RejectReason::InvalidToken,
            )
            .await
            .unwrap();
        drop(stream_h2_tok);
        let mut buf_h2_tok: Vec<u8> = Vec::new();
        let _: usize = client_h2_tok.read_to_end(&mut buf_h2_tok).await.unwrap();
        assert_eq!(ctx_h2_tok.get_response().get_status_code(), 401);

        let (mut stream_h2_403, mut client_h2_403): (Stream, TcpStream) =
            make_connected_pair().await;
        let mut ctx_h2_403: Context = make_ctx(Method::Get, "/write");
        ctx_h2_403.get_mut_request().set_version(HttpVersion::Http2);
        engine
            .send_rejection(
                &mut stream_h2_403,
                &mut ctx_h2_403,
                OAuth2RejectReason::InsufficientScope,
            )
            .await
            .unwrap();
        drop(stream_h2_403);
        let mut buf_h2_403: Vec<u8> = Vec::new();
        let _: usize = client_h2_403.read_to_end(&mut buf_h2_403).await.unwrap();
        assert_eq!(ctx_h2_403.get_response().get_status_code(), 403);

        let now_edge: u64 = current_unix_secs();
        let monitor_engine: OAuth2Engine = OAuth2Engine::new(
            OAuth2Config::default()
                .with_mode(OAuth2Mode::Monitor)
                .with_cache_ttl_secs(0)
                .with_negative_cache_ttl_secs(0),
            StaticTokenIntrospector::new().with_token(
                "mon_valid_tok_0123456789",
                OAuth2IntrospectionRecord::active("mon-user"),
            ),
        )
        .unwrap();
        let mut ctx_mon: Context = make_ctx(Method::Get, "/any");
        let mon_out: OAuth2Outcome = monitor_engine.try_authorize_sync(&mut ctx_mon).unwrap();
        assert!(mon_out.get_allowed());
        assert_eq!(
            mon_out.get_reject_reason(),
            Some(OAuth2RejectReason::MissingToken)
        );
        let mon_sync: Option<Status> = monitor_engine.try_handle_sync_fast(&mut ctx_mon);
        assert_eq!(mon_sync, Some(Status::Continue));

        let mut ctx_mon_ok: Context = make_ctx(Method::Get, "/any");
        put_header(
            &mut ctx_mon_ok,
            AUTHORIZATION,
            "Bearer mon_valid_tok_0123456789",
        );
        assert!(
            monitor_engine
                .try_authorize_sync(&mut ctx_mon_ok)
                .unwrap()
                .get_allowed()
        );

        let mut ctx_mon_unk: Context = make_ctx(Method::Get, "/any");
        put_header(
            &mut ctx_mon_unk,
            AUTHORIZATION,
            "Bearer mon_unknown_tok_012345",
        );
        assert!(
            monitor_engine
                .try_authorize_sync(&mut ctx_mon_unk)
                .unwrap()
                .get_allowed()
        );

        let zero_skew_engine: OAuth2Engine = OAuth2Engine::new(
            OAuth2Config::default()
                .with_clock_skew_secs(0)
                .with_cache_ttl_secs(60),
            StaticTokenIntrospector::new().with_token(
                "edge_exp_tok_0123456789",
                OAuth2IntrospectionRecord::active("edge-user").with_exp(now_edge),
            ),
        )
        .unwrap();
        let mut ctx_edge: Context = make_ctx(Method::Get, "/any");
        put_header(
            &mut ctx_edge,
            AUTHORIZATION,
            "Bearer edge_exp_tok_0123456789",
        );
        let _: OAuth2Outcome = zero_skew_engine.try_authorize_sync(&mut ctx_edge).unwrap();

        let mut ctx_uncached_unknown: Context = make_ctx(Method::Get, "/any");
        put_header(
            &mut ctx_uncached_unknown,
            AUTHORIZATION,
            "Bearer uncached_unknown_01234567",
        );
        assert_eq!(
            zero_skew_engine.try_handle_sync_fast(&mut ctx_uncached_unknown),
            None
        );

        let static_intro: StaticTokenIntrospector = StaticTokenIntrospector::new().with_token(
            "static_async_tok",
            OAuth2IntrospectionRecord::active("static-sub"),
        );
        assert!(
            static_intro
                .introspect("static_async_tok")
                .await
                .unwrap()
                .is_some()
        );
    });
}

#[test]
fn test_plugin_lifecycle_and_server_hook() {
    let rt: Runtime = Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let (mut stream_uninit, _client_u): (Stream, TcpStream) = make_connected_pair().await;
        let mut ctx_u: Context = make_ctx(Method::Get, "/protected");
        assert!(!OAuth2Plugin::is_initialized());
        assert!(OAuth2Plugin::engine().is_none());
        assert!(OAuth2Plugin::metrics().is_none());
        assert_eq!(
            OAuth2Hook::try_handle_sync(&mut stream_uninit, &mut ctx_u),
            Some(Status::Continue)
        );
        let hook_u: OAuth2Hook = OAuth2Hook::new(&mut stream_uninit, &mut ctx_u).await;
        assert_eq!(
            hook_u.handle(&mut stream_uninit, &mut ctx_u).await,
            Status::Continue
        );

        let intro: StaticTokenIntrospector = StaticTokenIntrospector::new()
            .with_token(
                "live_hook_token_0123456789",
                OAuth2IntrospectionRecord::active("hook-user").with_scope("api:read"),
            )
            .with_token(
                "low_scope_token_0123456789",
                OAuth2IntrospectionRecord::active("low-user"),
            );
        let cfg: OAuth2Config = OAuth2Config::default()
            .with_realm("hook-realm")
            .with_exempt_path("/health")
            .with_scope_rule(OAuth2ScopeRule::require_all(["api:read"]).with_path_prefix("/api"));
        let _engine: OAuth2Engine = OAuth2Plugin::init(cfg.clone(), intro.clone()).unwrap();
        assert!(OAuth2Plugin::is_initialized());
        assert!(OAuth2Plugin::engine().is_some());
        assert!(OAuth2Plugin::metrics().is_some());
        assert_eq!(
            OAuth2Plugin::init(cfg, intro).err(),
            Some(OAuth2Error::AlreadyInitialized)
        );

        let (mut stream_ok, _client_ok): (Stream, TcpStream) = make_connected_pair().await;
        let mut ctx_exempt: Context = make_ctx(Method::Get, "/health");
        assert_eq!(
            OAuth2Hook::try_handle_sync(&mut stream_ok, &mut ctx_exempt),
            Some(Status::Continue)
        );
        let mut ctx_ok: Context = make_ctx(Method::Get, "/api/items");
        put_header(
            &mut ctx_ok,
            AUTHORIZATION,
            "Bearer live_hook_token_0123456789",
        );
        assert_eq!(
            OAuth2Hook::try_handle_sync(&mut stream_ok, &mut ctx_ok),
            None
        );
        let hook_ok: OAuth2Hook = OAuth2Hook::new(&mut stream_ok, &mut ctx_ok).await;
        assert_eq!(
            hook_ok.handle(&mut stream_ok, &mut ctx_ok).await,
            Status::Continue
        );
        assert_eq!(
            OAuth2Hook::try_handle_sync(&mut stream_ok, &mut ctx_ok),
            Some(Status::Continue)
        );

        let (mut stream_rej, mut client_rej): (Stream, TcpStream) = make_connected_pair().await;
        let mut ctx_rej: Context = make_ctx(Method::Get, "/api/items");
        assert_eq!(
            OAuth2Hook::try_handle_sync(&mut stream_rej, &mut ctx_rej),
            None
        );
        let hook_rej: OAuth2Hook = OAuth2Hook::new(&mut stream_rej, &mut ctx_rej).await;
        assert_eq!(
            hook_rej.handle(&mut stream_rej, &mut ctx_rej).await,
            Status::Reject
        );
        drop(stream_rej);
        let mut raw_rej: Vec<u8> = Vec::new();
        let _: usize = client_rej.read_to_end(&mut raw_rej).await.unwrap();
        assert!(String::from_utf8_lossy(&raw_rej).starts_with("HTTP/1.1 401 Unauthorized\r\n"));

        let (mut stream_low, mut client_low): (Stream, TcpStream) = make_connected_pair().await;
        let mut ctx_low: Context = make_ctx(Method::Get, "/api/items");
        put_header(
            &mut ctx_low,
            AUTHORIZATION,
            "Bearer low_scope_token_0123456789",
        );
        assert_eq!(
            OAuth2Hook::try_handle_sync(&mut stream_low, &mut ctx_low),
            None
        );
        let hook_low: OAuth2Hook = OAuth2Hook::new(&mut stream_low, &mut ctx_low).await;
        assert_eq!(
            hook_low.handle(&mut stream_low, &mut ctx_low).await,
            Status::Reject
        );
        drop(stream_low);
        let mut raw_low: Vec<u8> = Vec::new();
        let _: usize = client_low.read_to_end(&mut raw_low).await.unwrap();
        assert!(String::from_utf8_lossy(&raw_low).starts_with("HTTP/1.1 403 Forbidden\r\n"));

        assert_eq!(
            OAuth2Hook::try_handle_sync(&mut stream_ok, &mut ctx_low),
            None
        );

        let mut ctx_neg: Context = make_ctx(Method::Get, "/api/items");
        put_header(&mut ctx_neg, AUTHORIZATION, "Bearer unknown_tok_0123456789");
        let (mut stream_n1, _c1): (Stream, TcpStream) = make_connected_pair().await;
        let hook_n1: OAuth2Hook = OAuth2Hook::new(&mut stream_n1, &mut ctx_neg).await;
        assert_eq!(
            hook_n1.handle(&mut stream_n1, &mut ctx_neg).await,
            Status::Reject
        );
        assert_eq!(
            OAuth2Hook::try_handle_sync(&mut stream_ok, &mut ctx_neg),
            None
        );
        assert!(constant_time_eq(b"0123456789abcdef", b"0123456789abcdef"));
        assert!(!constant_time_eq(b"0123456789abcdef", b"0123456789abcdeX"));
        let eng: OAuth2Engine = OAuth2Plugin::engine().unwrap();
        let mut ka_ctx: Context = make_ctx(Method::Get, "/api/items");
        put_header(
            &mut ka_ctx,
            AUTHORIZATION,
            "Bearer live_hook_token_0123456789",
        );
        let _: Option<OAuth2Outcome> = eng.try_authorize_sync(&mut ka_ctx);
        let _: Option<OAuth2Outcome> = eng.try_authorize_sync(&mut ka_ctx);
        let shared_p: ArcAnySendSync = Arc::clone(
            ka_ctx
                .get_attributes()
                .get(ATTR_OAUTH2_PRINCIPAL_MAP_KEY)
                .unwrap(),
        );
        let _: Option<OAuth2Outcome> = eng.try_authorize_sync(&mut ka_ctx);
        drop(shared_p);
        ka_ctx
            .get_mut_attributes()
            .insert(ATTR_OAUTH2_PRINCIPAL_MAP_KEY.to_owned(), Arc::new(1u8));
        let _: Option<OAuth2Outcome> = eng.try_authorize_sync(&mut ka_ctx);

        let mut large_ctx: Context = make_ctx(Method::Get, "/api/items");
        assert!(find_header_front_ref(large_ctx.get_request().get_headers(), "x-h").is_none());
        assert!(find_query_front_ref(large_ctx.get_request().get_querys(), "q").is_none());
        assert!(find_attr_ref(large_ctx.get_attributes(), "a").is_none());
        assert!(find_attr_mut(large_ctx.get_mut_attributes(), "a").is_none());
        for i in 0..20usize {
            let _: Option<VecDeque<String>> = large_ctx
                .get_mut_request()
                .get_mut_headers()
                .insert(format!("x-hdr-{i}"), VecDeque::from([format!("hv-{i}")]));
            let _: Option<VecDeque<String>> = large_ctx
                .get_mut_request()
                .get_mut_querys()
                .insert(format!("qp-{i}"), VecDeque::from([format!("qv-{i}")]));
            large_ctx.set_attribute(format!("at-{i}"), i);
        }
        assert_eq!(
            find_header_front_ref(large_ctx.get_request().get_headers(), "x-hdr-3"),
            Some("hv-3")
        );
        assert_eq!(
            find_header_front_ref(large_ctx.get_request().get_headers(), "x-absent"),
            None
        );
        assert_eq!(
            find_query_front_ref(large_ctx.get_request().get_querys(), "qp-3"),
            Some("qv-3")
        );
        assert_eq!(
            find_query_front_ref(large_ctx.get_request().get_querys(), "qp-absent"),
            None
        );
        assert!(find_attr_ref(large_ctx.get_attributes(), "at-absent").is_none());
        assert!(find_attr_mut(large_ctx.get_mut_attributes(), "at-absent").is_none());
        set_req_header_reuse(
            large_ctx.get_mut_request().get_mut_headers(),
            "x-hdr-3",
            "new-v",
        );
        set_req_header_reuse(
            large_ctx.get_mut_request().get_mut_headers(),
            "x-new-large",
            "v1",
        );
        let _: Option<VecDeque<String>> = large_ctx
            .get_mut_request()
            .get_mut_headers()
            .insert("x-empty-dq".to_owned(), VecDeque::new());
        set_req_header_reuse(
            large_ctx.get_mut_request().get_mut_headers(),
            "x-empty-dq",
            "filled",
        );
        assert_eq!(
            find_header_front_ref(large_ctx.get_request().get_headers(), "x-empty-dq"),
            Some("filled")
        );
        let mut small_hdr_ctx: Context = make_ctx(Method::Get, "/api");
        let _: Option<VecDeque<String>> = small_hdr_ctx
            .get_mut_request()
            .get_mut_headers()
            .insert("x-small".to_owned(), VecDeque::from(["v0".to_owned()]));
        let _: Option<VecDeque<String>> = small_hdr_ctx
            .get_mut_request()
            .get_mut_querys()
            .insert("q-same".to_owned(), VecDeque::from(["1".to_owned()]));
        let _: Option<ArcAnySendSync> = small_hdr_ctx
            .get_mut_attributes()
            .insert("a-same".to_owned(), Arc::new(1u8));
        assert_eq!(
            find_header_front_ref(small_hdr_ctx.get_request().get_headers(), "x-other"),
            None
        );
        assert_eq!(
            find_query_front_ref(small_hdr_ctx.get_request().get_querys(), "q-same"),
            Some("1")
        );
        assert_eq!(
            find_query_front_ref(small_hdr_ctx.get_request().get_querys(), "q-diff"),
            None
        );
        assert_eq!(
            find_query_front_ref(small_hdr_ctx.get_request().get_querys(), "q"),
            None
        );
        assert!(find_attr_ref(small_hdr_ctx.get_attributes(), "a-same").is_some());
        assert!(find_attr_ref(small_hdr_ctx.get_attributes(), "a-diff").is_none());
        assert!(find_attr_ref(small_hdr_ctx.get_attributes(), "a").is_none());
        assert!(find_attr_mut(small_hdr_ctx.get_mut_attributes(), "a-same").is_some());
        assert!(find_attr_mut(small_hdr_ctx.get_mut_attributes(), "a-diff").is_none());
        assert!(find_attr_mut(small_hdr_ctx.get_mut_attributes(), "a").is_none());
        set_req_header_reuse(
            small_hdr_ctx.get_mut_request().get_mut_headers(),
            "x-small",
            "v1",
        );

        let small_ex_eng: OAuth2Engine = OAuth2Engine::new(
            OAuth2Config::default()
                .with_exempt_path("/health")
                .with_exempt_path("/healthz")
                .with_exempt_prefix("/pub")
                .with_exempt_prefix("/public-longer"),
            StaticTokenIntrospector::new(),
        )
        .unwrap();
        let mut ctx_ex_sm_miss: Context = make_ctx(Method::Get, "/hexxxx");
        assert!(
            !small_ex_eng
                .try_authorize_sync(&mut ctx_ex_sm_miss)
                .unwrap()
                .get_allowed()
        );
        let mut ctx_ex_sm_mask: Context = make_ctx(Method::Get, "/zzzzzz");
        assert!(
            !small_ex_eng
                .try_authorize_sync(&mut ctx_ex_sm_mask)
                .unwrap()
                .get_allowed()
        );
        let mut ctx_ex_sm_len: Context = make_ctx(Method::Get, "/he");
        assert!(
            !small_ex_eng
                .try_authorize_sync(&mut ctx_ex_sm_len)
                .unwrap()
                .get_allowed()
        );

        let src_eng: OAuth2Engine = OAuth2Engine::new(
            OAuth2Config::default()
                .with_allow_query_token(true)
                .with_exempt_path("/")
                .with_exempt_prefix("/")
                .with_scope_rule(
                    OAuth2ScopeRule::require_all(["api:write"])
                        .with_path_prefix("/writes")
                        .with_methods_mask(method_bit(&Method::Post)),
                ),
            StaticTokenIntrospector::new().with_token(
                "multi_src_tok_0123456789",
                OAuth2IntrospectionRecord::active("src-user"),
            ),
        )
        .unwrap();
        let mut ctx_root_ex: Context = make_ctx(Method::Get, "/");
        assert!(
            src_eng
                .try_authorize_sync(&mut ctx_root_ex)
                .unwrap()
                .get_allowed()
        );
        let mut ctx_root_pref_sub: Context = make_ctx(Method::Get, "/sub");
        assert!(
            src_eng
                .try_authorize_sync(&mut ctx_root_pref_sub)
                .unwrap()
                .get_allowed()
        );

        let mut many_ex_cfg: OAuth2Config = OAuth2Config::default()
            .with_allow_query_token(true)
            .with_exempt_prefix("/public")
            .with_scope_rule(
                OAuth2ScopeRule::require_all(["api:write"])
                    .with_path_prefix("/writes")
                    .with_methods_mask(method_bit(&Method::Post)),
            );
        for i in 0..12usize {
            many_ex_cfg = many_ex_cfg.with_exempt_path(format!("/ex/{i}"));
        }
        let many_ex_eng: OAuth2Engine = OAuth2Engine::new(
            many_ex_cfg,
            StaticTokenIntrospector::new().with_token(
                "multi_src_tok_0123456789",
                OAuth2IntrospectionRecord::active("src-user"),
            ),
        )
        .unwrap();
        let mut ctx_ex_hit: Context = make_ctx(Method::Get, "/ex/5");
        assert!(
            many_ex_eng
                .try_authorize_sync(&mut ctx_ex_hit)
                .unwrap()
                .get_allowed()
        );
        let mut ctx_ex_miss: Context = make_ctx(Method::Get, "/ex/99");
        put_header(
            &mut ctx_ex_miss,
            AUTHORIZATION,
            "Bearer multi_src_tok_0123456789",
        );
        assert!(
            many_ex_eng
                .try_authorize_sync(&mut ctx_ex_miss)
                .unwrap()
                .get_allowed()
        );
        let mut ctx_q_src: Context = make_ctx(Method::Get, "/writes/item");
        let _: Option<VecDeque<String>> = ctx_q_src.get_mut_request().get_mut_querys().insert(
            "access_token".to_owned(),
            VecDeque::from(["multi_src_tok_0123456789".to_owned()]),
        );
        assert_eq!(
            many_ex_eng.try_handle_sync_fast(&mut ctx_q_src),
            Some(Status::Continue)
        );
        assert_eq!(
            OAuth2Plugin::get_principal(&ctx_q_src)
                .unwrap()
                .get_source(),
            TokenSource::Query
        );
        let mut ctx_short_p: Context = make_ctx(Method::Get, "/");
        assert!(
            !many_ex_eng
                .try_authorize_sync(&mut ctx_short_p)
                .unwrap()
                .get_allowed()
        );
        let mut ctx_pref_miss: Context = make_ctx(Method::Get, "/private/doc");
        assert!(
            !many_ex_eng
                .try_authorize_sync(&mut ctx_pref_miss)
                .unwrap()
                .get_allowed()
        );
        assert!(!segment_prefix_matches("/x/y", "/a/y"));
        assert!(!segment_prefix_matches("/a/z", "/a/y"));
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(constant_time_eq(b"abcd", b"abcd"));
        assert!(!constant_time_eq(b"abcd", b"abce"));
        assert!(constant_time_eq(b"abcdefg", b"abcdefg"));
        assert!(!constant_time_eq(b"abcdefg", b"abcdefx"));
        assert!(constant_time_eq(b"abcdefgh", b"abcdefgh"));
        assert!(!constant_time_eq(b"abcdefgh", b"abcdefgx"));
        assert!(constant_time_eq(b"abcdefghijkl", b"abcdefghijkl"));
        assert!(!constant_time_eq(b"abcdefghijkl", b"abcdefghijkx"));
        let long_ex_path: String = format!("/{}", "e".repeat(66));
        let long_ex_miss: String = format!("/{}", "z".repeat(66));
        let edge_cfg: OAuth2Config = OAuth2Config::default()
            .with_exempt_path("/")
            .with_exempt_path(long_ex_path.clone())
            .with_scope_rule(
                OAuth2ScopeRule::require_all(["api:read"])
                    .with_path_prefix("/v1")
                    .with_path_prefix("/longer_prefix"),
            )
            .with_scope_rule(OAuth2ScopeRule::require_all(["api:root"]).with_path_prefix("/"));
        let edge_eng: OAuth2Engine = OAuth2Engine::new(
            edge_cfg,
            StaticTokenIntrospector::new().with_token(
                "edge_tok_0123456789abcd",
                OAuth2IntrospectionRecord::active("edge-user")
                    .with_scope("api:read")
                    .with_scope("api:root"),
            ),
        )
        .unwrap();
        let mut ctx_root_ex: Context = make_ctx(Method::Get, "/");
        assert!(
            edge_eng
                .try_authorize_sync(&mut ctx_root_ex)
                .unwrap()
                .get_allowed()
        );
        let mut ctx_empty_p: Context = make_ctx(Method::Get, "");
        assert!(
            !edge_eng
                .try_authorize_sync(&mut ctx_empty_p)
                .unwrap()
                .get_allowed()
        );
        let mut ctx_one_p: Context = make_ctx(Method::Get, "x");
        assert!(
            !edge_eng
                .try_authorize_sync(&mut ctx_one_p)
                .unwrap()
                .get_allowed()
        );
        let mut ctx_long_ex: Context = make_ctx(Method::Get, &long_ex_path);
        assert!(
            edge_eng
                .try_authorize_sync(&mut ctx_long_ex)
                .unwrap()
                .get_allowed()
        );
        let mut ctx_long_miss: Context = make_ctx(Method::Get, &long_ex_miss);
        put_header(
            &mut ctx_long_miss,
            AUTHORIZATION,
            "Bearer edge_tok_0123456789abcd",
        );
        assert!(
            edge_eng
                .try_authorize_sync(&mut ctx_long_miss)
                .unwrap()
                .get_allowed()
        );
        let mut ctx_short_rule: Context = make_ctx(Method::Get, "/z");
        put_header(
            &mut ctx_short_rule,
            AUTHORIZATION,
            "Bearer edge_tok_0123456789abcd",
        );
        assert!(
            edge_eng
                .try_authorize_sync(&mut ctx_short_rule)
                .unwrap()
                .get_allowed()
        );
        let mut ctx_noslash_rule: Context = make_ctx(Method::Get, "x");
        put_header(
            &mut ctx_noslash_rule,
            AUTHORIZATION,
            "Bearer edge_tok_0123456789abcd",
        );
        assert!(
            edge_eng
                .try_authorize_sync(&mut ctx_noslash_rule)
                .unwrap()
                .get_allowed()
        );
        let root_pfx_ex_eng: OAuth2Engine = OAuth2Engine::new(
            OAuth2Config::default().with_exempt_prefix("/"),
            StaticTokenIntrospector::new(),
        )
        .unwrap();
        let mut ctx_noslash_ex: Context = make_ctx(Method::Get, "noslash");
        assert!(
            !root_pfx_ex_eng
                .try_authorize_sync(&mut ctx_noslash_ex)
                .unwrap()
                .get_allowed()
        );
        let excl_only_eng: OAuth2Engine = OAuth2Engine::new(
            OAuth2Config::default().with_scope_rule(
                OAuth2ScopeRule::require_all(["api:excl"]).with_exclude_prefix("/skip"),
            ),
            StaticTokenIntrospector::new().with_token(
                "excl_tok_0123456789abcd",
                OAuth2IntrospectionRecord::active("excl-user").with_scope("api:excl"),
            ),
        )
        .unwrap();
        let mut ctx_excl_hit: Context = make_ctx(Method::Get, "/protected");
        put_header(
            &mut ctx_excl_hit,
            AUTHORIZATION,
            "Bearer excl_tok_0123456789abcd",
        );
        assert!(
            excl_only_eng
                .try_authorize_sync(&mut ctx_excl_hit)
                .unwrap()
                .get_allowed()
        );
    });
}
