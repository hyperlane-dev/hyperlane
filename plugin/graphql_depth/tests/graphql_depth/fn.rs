use super::*;

fn add_req_header(req: &mut Request, name: &str, value: &str) {
    let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(name.to_owned(), vals);
}

fn add_req_query(req: &mut Request, key: &str, value: &str) {
    let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_querys().insert(key.to_owned(), vals);
}

fn build_post_context(path: &str, content_type: Option<&str>, body: &[u8]) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_method(Method::Post);
    req.set_version(HttpVersion::Http1_1);
    req.set_path(path.to_owned());
    if let Some(ct) = content_type {
        add_req_header(req, CONTENT_TYPE, ct);
    }
    req.set_body(body.to_vec());
    ctx
}

fn build_get_context(path: &str, query: Option<&str>, is_head: bool) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_method(if is_head { Method::Head } else { Method::Get });
    req.set_version(HttpVersion::Http1_1);
    req.set_path(path.to_owned());
    if let Some(q) = query {
        add_req_query(req, URL_PARAM_QUERY, q);
    }
    ctx
}

async fn make_connected_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (server_res, client_res): (io::Result<(TcpStream, SocketAddr)>, io::Result<TcpStream>) =
        tokio::join!(listener.accept(), TcpStream::connect(addr));
    let (server_tcp, _): (TcpStream, SocketAddr) = server_res.unwrap();
    let client_tcp: TcpStream = client_res.unwrap();
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client_tcp,
    )
}

async fn read_wire_chunk(mut client: TcpStream) -> String {
    let mut chunk: [u8; 1024] = [0u8; 1024];
    let n: usize = client.read(&mut chunk).await.unwrap();
    from_utf8(&chunk[..n]).unwrap().to_owned()
}

#[test]
fn test_presets_and_validation_errors() {
    let d: GraphQlDepthConfig = GraphQlDepthConfig::default();
    assert!(d.get_enabled());
    let s: GraphQlDepthConfig = GraphQlDepthConfig::strict_public_api();
    assert_eq!(s.get_max_depth(), 6);
    assert!(s.get_block_introspection());
    assert!(s.get_allow_typename());
    let f: GraphQlDepthConfig = GraphQlDepthConfig::federated_gateway();
    assert_eq!(f.get_max_depth(), 12);
    let a: GraphQlDepthConfig = GraphQlDepthConfig::anti_alias_and_introspection();
    assert!(!a.get_allow_typename());
    assert_eq!(a.get_max_batch_operations(), 1);
    let p: GraphQlDepthConfig = GraphQlDepthConfig::permissive_internal();
    assert_eq!(p.get_max_depth(), 20);
    let m: GraphQlDepthConfig = GraphQlDepthConfig::monitor_audit();
    assert!(m.get_monitor_only());
    for preset in [d, s, f, a, p, m] {
        let eng: GraphQlDepthEngine = GraphQlDepthEngine::new(preset).unwrap();
        assert_eq!(eng.stats().get_total_requests(), 0);
    }
    let mut bad_bytes: GraphQlDepthConfig = GraphQlDepthConfig::default();
    bad_bytes.set_max_query_bytes(8);
    let e1: GraphQlDepthError = GraphQlDepthEngine::new(bad_bytes).err().unwrap();
    assert_eq!(e1, GraphQlDepthError::InvalidMaxQueryBytes);
    assert!(!e1.to_string().is_empty());
    let mut bad_batch: GraphQlDepthConfig = GraphQlDepthConfig::default();
    bad_batch.set_max_batch_operations(0);
    let e2: GraphQlDepthError = GraphQlDepthEngine::new(bad_batch).err().unwrap();
    assert_eq!(e2, GraphQlDepthError::InvalidMaxBatchOperations);
    assert!(!e2.to_string().is_empty());
    let mut bad_status: GraphQlDepthConfig = GraphQlDepthConfig::default();
    bad_status.set_reject_status_code(500);
    let e3: GraphQlDepthError = GraphQlDepthEngine::new(bad_status).err().unwrap();
    assert_eq!(e3, GraphQlDepthError::InvalidRejectStatus(500));
    assert!(e3.to_string().contains("500"));
    let mut bad_large_status: GraphQlDepthConfig = GraphQlDepthConfig::default();
    bad_large_status.set_too_large_status_code(418);
    assert_eq!(
        GraphQlDepthEngine::new(bad_large_status).err().unwrap(),
        GraphQlDepthError::InvalidRejectStatus(418)
    );
    let mut bad_path: GraphQlDepthConfig = GraphQlDepthConfig::default();
    bad_path.set_paths(vec![String::from("graphql")]);
    let e4: GraphQlDepthError = GraphQlDepthEngine::new(bad_path).err().unwrap();
    assert!(matches!(e4, GraphQlDepthError::InvalidPath(_)));
    assert!(e4.to_string().contains("graphql"));
    let mut bad_path_ctl: GraphQlDepthConfig = GraphQlDepthConfig::default();
    bad_path_ctl.set_paths(vec![String::from("/bad\npath")]);
    assert!(GraphQlDepthEngine::new(bad_path_ctl).is_err());
    let mut bad_path_del: GraphQlDepthConfig = GraphQlDepthConfig::default();
    bad_path_del.set_paths(vec![String::from("/bad\x7fpath")]);
    assert!(GraphQlDepthEngine::new(bad_path_del).is_err());
    let mut bad_prefix: GraphQlDepthConfig = GraphQlDepthConfig::default();
    bad_prefix.set_path_prefixes(vec![String::new()]);
    assert!(GraphQlDepthEngine::new(bad_prefix).is_err());
    let mut bad_weight_zero: GraphQlDepthConfig = GraphQlDepthConfig::default();
    bad_weight_zero.set_field_weights(vec![GraphQlFieldWeight::weighted("edges", 0)]);
    let e5: GraphQlDepthError = GraphQlDepthEngine::new(bad_weight_zero).err().unwrap();
    assert!(matches!(e5, GraphQlDepthError::InvalidFieldWeight(_)));
    assert!(e5.to_string().contains("edges"));
    let mut bad_weight_name: GraphQlDepthConfig = GraphQlDepthConfig::default();
    bad_weight_name.set_field_weights(vec![GraphQlFieldWeight::weighted("1bad", 2)]);
    assert!(GraphQlDepthEngine::new(bad_weight_name).is_err());
    let mut bad_weight_cont: GraphQlDepthConfig = GraphQlDepthConfig::default();
    bad_weight_cont.set_field_weights(vec![GraphQlFieldWeight::weighted("bad-name", 2)]);
    assert!(GraphQlDepthEngine::new(bad_weight_cont).is_err());
    let mut bad_weight_empty: GraphQlDepthConfig = GraphQlDepthConfig::default();
    bad_weight_empty.set_field_weights(vec![GraphQlFieldWeight::weighted("", 2)]);
    assert!(GraphQlDepthEngine::new(bad_weight_empty).is_err());
    assert!(!GraphQlDepthError::AlreadyInitialized.to_string().is_empty());
}

#[test]
fn test_simd_helpers_and_path_matching() {
    let long_ws: String = format!("{}{}query {{ a }}", " ".repeat(20), ",\t\r\n".repeat(5));
    let pos_ws: usize = skip_gql_ws_simd(long_ws.as_bytes(), 0);
    assert_eq!(pos_ws, 40);
    let partial_ws: &[u8] = b"    query { a }          ";
    assert_eq!(skip_gql_ws_simd(partial_ws, 0), 4);
    let short_ws: &[u8] = b"  x";
    assert_eq!(skip_gql_ws_simd(short_ws, 0), 2);
    let comment_long: String = format!("#{}\nnext", "a".repeat(35));
    assert_eq!(find_newline_simd(comment_long.as_bytes(), 1), 36);
    let comment_no_lf: String = format!("#{}", "b".repeat(35));
    assert_eq!(find_newline_simd(comment_no_lf.as_bytes(), 1), 36);
    assert_eq!(find_newline_simd(b"abc\ndef", 0), 3);
    assert_eq!(find_newline_simd(b"abcdef", 0), 6);
    let str_long: String = format!("{}x\"end", "a".repeat(33));
    assert_eq!(find_quote_or_backslash_simd(str_long.as_bytes(), 0), 34);
    let str_bs_long: String = format!("{}\\n", "a".repeat(20));
    assert_eq!(find_quote_or_backslash_simd(str_bs_long.as_bytes(), 0), 20);
    let str_none: String = "a".repeat(35);
    assert_eq!(find_quote_or_backslash_simd(str_none.as_bytes(), 0), 35);
    assert_eq!(find_quote_or_backslash_simd(b"ab\"cd", 0), 2);
    assert_eq!(find_quote_or_backslash_simd(b"ab\\cd", 0), 2);
    assert_eq!(find_quote_or_backslash_simd(b"abcd", 0), 4);
    assert_eq!(length_mask_bit(0), 1);
    assert_eq!(length_mask_bit(64), 1);
    assert_eq!(length_mask_bit(8), 1u64 << 8);
    let mut cfg: GraphQlDepthConfig = GraphQlDepthConfig::default();
    cfg.set_paths(vec![
        String::from("/"),
        String::from("/g1"),
        String::from("/g2"),
        String::from("/g3"),
        String::from("/g4"),
        String::from("/g5"),
        String::from("/g6"),
        String::from("/g7"),
        String::from("/g8"),
        String::from("/g9/"),
    ]);
    cfg.set_path_prefixes(vec![String::from("/api/graphql"), String::from("/v2")]);
    cfg.set_reject_status_code(429);
    cfg.set_too_large_status_code(400);
    cfg.set_max_depth(0);
    cfg.set_max_complexity(0);
    cfg.set_max_aliases(0);
    cfg.set_max_directives(0);
    cfg.set_max_root_fields(0);
    cfg.set_max_total_fields(0);
    cfg.set_max_tokens(0);
    cfg.set_field_weights(vec![
        GraphQlFieldWeight::weighted("search", 5),
        GraphQlFieldWeight::weighted("search", 9),
        GraphQlFieldWeight::weighted("edges", 3),
        GraphQlFieldWeight::weighted("z_very_long_expensive_field_name", 11),
    ]);
    let engine: GraphQlDepthEngine = GraphQlDepthEngine::new(cfg).unwrap();
    assert!(engine.inner.matches_path("/"));
    assert!(engine.inner.matches_path("///"));
    assert!(engine.inner.matches_path("/g9"));
    assert!(engine.inner.matches_path("/g9/"));
    assert!(!engine.inner.matches_path("/g0"));
    assert!(engine.inner.matches_path("/api/graphql"));
    assert!(engine.inner.matches_path("/api/graphql/v1"));
    assert!(!engine.inner.matches_path("/api/graphqlx"));
    assert!(!engine.inner.matches_path("/other"));
    assert!(!engine.inner.matches_path(""));
    assert_eq!(engine.inner.field_weights.weight_for(b"search"), 9);
    assert_eq!(engine.inner.field_weights.weight_for(b"secret"), 1);
    assert_eq!(engine.inner.field_weights.weight_for(b"a"), 1);
    assert_eq!(engine.inner.field_weights.weight_for(b"z_other"), 1);
    let mut root_pref_cfg: GraphQlDepthConfig = GraphQlDepthConfig::default();
    root_pref_cfg.set_paths(vec![String::from("/custom")]);
    root_pref_cfg.set_path_prefixes(vec![String::from("/")]);
    let root_eng: GraphQlDepthEngine = GraphQlDepthEngine::new(root_pref_cfg).unwrap();
    assert!(root_eng.inner.matches_path("/"));
    assert!(root_eng.inner.matches_path("/anything/here"));
    let mut small_exact_cfg: GraphQlDepthConfig = GraphQlDepthConfig::default();
    small_exact_cfg.set_paths(vec![String::from("/gql"), String::from("/graph")]);
    let small_eng: GraphQlDepthEngine = GraphQlDepthEngine::new(small_exact_cfg).unwrap();
    assert!(small_eng.inner.matches_path("/gql"));
    assert!(!small_eng.inner.matches_path("/gqz"));
    let mut num_buf: U32StackBuf = [MaybeUninit::uninit(); U32_STACK_BUF_LEN];
    assert_eq!(format_u32_stack(0, &mut num_buf), "0");
    assert_eq!(format_u32_stack(42, &mut num_buf), "42");
    assert_eq!(format_u32_stack(12345, &mut num_buf), "12345");
    assert_eq!(reject_status_reason(400), REASON_BAD_REQUEST);
    assert_eq!(reject_status_reason(413), REASON_PAYLOAD_TOO_LARGE);
    assert_eq!(reject_status_reason(429), REASON_TOO_MANY_REQUESTS);
}

#[test]
fn test_graphql_streaming_analyzer_features_and_limits() {
    let mut cfg: GraphQlDepthConfig = GraphQlDepthConfig::strict_public_api();
    cfg.set_max_depth(4);
    cfg.set_max_aliases(3);
    cfg.set_max_directives(3);
    cfg.set_max_root_fields(3);
    cfg.set_max_total_fields(12);
    cfg.set_max_complexity(25);
    cfg.set_max_tokens(200);
    let engine: GraphQlDepthEngine = GraphQlDepthEngine::new(cfg.clone()).unwrap();
    let bom_query: &str = "\u{FEFF}# leading comment\nquery GetUser($id: ID! = \"1\", $filter: Filter = { a: [1, -2.5e+1] }) @cache(ttl: 60) {\n  u: user(id: $id, note: \"hello \\\"world\\\"\", doc: \"\"\"block \\\"\"\" \"inside\" text\"\"\") {\n    id\n    __typename\n    ... on Admin {\n      role\n    }\n    ... {\n      email\n    }\n    ...UserFrag\n  }\n}\nfragment UserFrag on User @fragDir {\n  profile {\n    avatar\n  }\n}";
    let m: GraphQlQueryMetrics = engine.analyze_query(bom_query);
    assert_eq!(m.get_violation(), None);
    assert_eq!(m.get_max_depth(), 3);
    assert_eq!(m.get_aliases(), 1);
    assert_eq!(m.get_directives(), 2);
    assert_eq!(m.get_root_fields(), 1);
    assert!(m.get_total_fields() >= 6);
    let m_mut: GraphQlQueryMetrics = engine.analyze_query("mutation DoIt { run }");
    assert_eq!(m_mut.get_violation(), None);
    let m_sub: GraphQlQueryMetrics = engine.analyze_query("subscription Watch { events }");
    assert_eq!(m_sub.get_violation(), None);
    let deep: GraphQlQueryMetrics = engine.analyze_query("{ a { b { c { d { e } } } } }");
    assert_eq!(
        deep.get_violation(),
        Some(GraphQlDepthViolation::MaxDepthExceeded)
    );
    assert_eq!(deep.get_max_depth(), 5);
    let frag_deep: GraphQlQueryMetrics = engine.analyze_query(
        "query { a { ...F1 } } fragment F1 on T { b { ...F2 } ...Unknown } fragment F2 on T { c { d { e } } }",
    );
    assert_eq!(
        frag_deep.get_violation(),
        Some(GraphQlDepthViolation::MaxDepthExceeded)
    );
    assert_eq!(frag_deep.get_max_depth(), 5);
    let frag_cache: GraphQlQueryMetrics =
        engine.analyze_query("query { a { ...F1 } b { ...F1 } } fragment F1 on T { x: id @d1 }");
    assert_eq!(frag_cache.get_violation(), None);
    assert_eq!(frag_cache.get_aliases(), 2);
    assert_eq!(frag_cache.get_directives(), 2);
    let cyclic: GraphQlQueryMetrics =
        engine.analyze_query("query { ...A } fragment A on T { ...B } fragment B on T { ...A }");
    assert_eq!(
        cyclic.get_violation(),
        Some(GraphQlDepthViolation::CyclicFragmentDetected)
    );
    assert!(cyclic.get_cyclic_fragment());
    let alias_bomb: GraphQlQueryMetrics = engine.analyze_query("{ a1: x a2: x a3: x a4: x }");
    assert_eq!(
        alias_bomb.get_violation(),
        Some(GraphQlDepthViolation::MaxAliasesExceeded)
    );
    let dir_bomb: GraphQlQueryMetrics = engine.analyze_query("{ a @d1 @d2 @d3 @d4 }");
    assert_eq!(
        dir_bomb.get_violation(),
        Some(GraphQlDepthViolation::MaxDirectivesExceeded)
    );
    let root_bomb: GraphQlQueryMetrics = engine.analyze_query("{ a b c d }");
    assert_eq!(
        root_bomb.get_violation(),
        Some(GraphQlDepthViolation::MaxRootFieldsExceeded)
    );
    let total_bomb: GraphQlQueryMetrics =
        engine.analyze_query("{ a { f1 f2 f3 f4 f5 f6 f7 f8 f9 f10 f11 f12 } }");
    assert_eq!(
        total_bomb.get_violation(),
        Some(GraphQlDepthViolation::MaxTotalFieldsExceeded)
    );
    let comp_bomb: GraphQlQueryMetrics =
        engine.analyze_query("{ search { connections { edges } } }");
    assert_eq!(
        comp_bomb.get_violation(),
        Some(GraphQlDepthViolation::MaxComplexityExceeded)
    );
    let intro_schema: GraphQlQueryMetrics = engine.analyze_query("{ __schema { types { name } } }");
    assert_eq!(
        intro_schema.get_violation(),
        Some(GraphQlDepthViolation::IntrospectionBlocked)
    );
    let intro_type: GraphQlQueryMetrics =
        engine.analyze_query("{ __type(name: \"User\") { name } }");
    assert_eq!(
        intro_type.get_violation(),
        Some(GraphQlDepthViolation::IntrospectionBlocked)
    );
    let intro_frag: GraphQlQueryMetrics =
        engine.analyze_query("query { ...I } fragment I on Q { __schema { queryType { name } } }");
    assert_eq!(
        intro_frag.get_violation(),
        Some(GraphQlDepthViolation::IntrospectionBlocked)
    );
    let mut no_typename_cfg: GraphQlDepthConfig = cfg.clone();
    no_typename_cfg.set_allow_typename(false);
    let no_typename_eng: GraphQlDepthEngine = GraphQlDepthEngine::new(no_typename_cfg).unwrap();
    let tn: GraphQlQueryMetrics = no_typename_eng.analyze_query("{ __typename }");
    assert_eq!(
        tn.get_violation(),
        Some(GraphQlDepthViolation::IntrospectionBlocked)
    );
    let mut tiny_tok_cfg: GraphQlDepthConfig = cfg.clone();
    tiny_tok_cfg.set_max_tokens(3);
    let tiny_tok_eng: GraphQlDepthEngine = GraphQlDepthEngine::new(tiny_tok_cfg).unwrap();
    assert_eq!(
        tiny_tok_eng.analyze_query("{ a b c d }").get_violation(),
        Some(GraphQlDepthViolation::MaxTokensExceeded)
    );
    let mut tiny_bytes_cfg: GraphQlDepthConfig = cfg.clone();
    tiny_bytes_cfg.set_max_query_bytes(16);
    let tiny_bytes_eng: GraphQlDepthEngine = GraphQlDepthEngine::new(tiny_bytes_cfg).unwrap();
    assert_eq!(
        tiny_bytes_eng
            .analyze_query("{ a_very_long_field_name }")
            .get_violation(),
        Some(GraphQlDepthViolation::MaxQueryBytesExceeded)
    );
}

#[test]
fn test_graphql_malformed_and_stack_caps() {
    let mut cfg: GraphQlDepthConfig = GraphQlDepthConfig::default();
    cfg.set_max_depth(0);
    cfg.set_max_tokens(0);
    cfg.set_max_total_fields(0);
    cfg.set_max_complexity(0);
    let engine: GraphQlDepthEngine = GraphQlDepthEngine::new(cfg.clone()).unwrap();
    for bad in [
        "",
        "   # only comment",
        "{ a(x: \"unterminated) }",
        "{ a(x: \"bad_escape\\",
        "{ a(x: \"\"\"unterminated block) }",
        "{ a(x: \"\"\"bad_bs\\) }",
        "{ a ) }",
        "{ a ] }",
        "}",
        "{ . }",
        "{ a: 123 }",
        "{ a ~ b }",
        "{ a { b }",
        "query Foo",
    ] {
        let m: GraphQlQueryMetrics = engine.analyze_query(bad);
        assert_eq!(
            m.get_violation(),
            Some(GraphQlDepthViolation::MalformedQuery),
            "bad={bad}"
        );
    }
    let mut huge_depth: String = String::new();
    for _ in 0..70 {
        huge_depth.push_str("{ a ");
    }
    for _ in 0..70 {
        huge_depth.push('}');
    }
    assert_eq!(
        engine.analyze_query(&huge_depth).get_violation(),
        Some(GraphQlDepthViolation::MalformedQuery)
    );
    let mut cap_depth_cfg: GraphQlDepthConfig = cfg.clone();
    cap_depth_cfg.set_max_depth(10);
    let cap_depth_eng: GraphQlDepthEngine = GraphQlDepthEngine::new(cap_depth_cfg).unwrap();
    assert_eq!(
        cap_depth_eng.analyze_query(&huge_depth).get_violation(),
        Some(GraphQlDepthViolation::MaxDepthExceeded)
    );
    let mut many_frags: String = String::from("query { a } ");
    for i in 0..35 {
        many_frags.push_str(&format!("fragment F{i} on T {{ id }} "));
    }
    assert_eq!(
        engine.analyze_query(&many_frags).get_violation(),
        Some(GraphQlDepthViolation::MaxComplexityExceeded)
    );
    let mut many_spreads: String = String::from("query { ");
    for _ in 0..70 {
        many_spreads.push_str("...F0 ");
    }
    many_spreads.push_str("} fragment F0 on T { id }");
    assert_eq!(
        engine.analyze_query(&many_spreads).get_violation(),
        Some(GraphQlDepthViolation::MaxComplexityExceeded)
    );
    let mut lenient_cfg: GraphQlDepthConfig = cfg;
    lenient_cfg.set_reject_malformed(false);
    let lenient_eng: GraphQlDepthEngine = GraphQlDepthEngine::new(lenient_cfg).unwrap();
    assert_eq!(lenient_eng.analyze_query("").get_violation(), None);
    assert_eq!(lenient_eng.analyze_query("{ broken").get_violation(), None);
    let extra_punct: GraphQlQueryMetrics =
        lenient_eng.analyze_query("query Q($x: Int! = 1) { a(b: [1, 2]) }");
    assert_eq!(extra_punct.get_violation(), None);
    let pipe_amp: GraphQlQueryMetrics = lenient_eng.analyze_query("{ a | b & c }");
    assert_eq!(pipe_amp.get_violation(), None);
}

#[test]
fn test_json_single_escaped_batch_and_malformed() {
    let mut cfg: GraphQlDepthConfig = GraphQlDepthConfig::strict_public_api();
    cfg.set_max_batch_operations(2);
    cfg.set_max_tokens(40);
    let engine: GraphQlDepthEngine = GraphQlDepthEngine::new(cfg.clone()).unwrap();
    let single: &[u8] =
        br#"{"operationName":"Q","variables":{"n":1,"arr":[true,null,{"k":"v"}]},"query":"{ user { id } }"}"#;
    let m1: GraphQlQueryMetrics = engine.analyze_json_payload(single);
    assert_eq!(m1.get_violation(), None);
    assert_eq!(m1.get_max_depth(), 2);
    let escaped: &[u8] =
        br#"{"query":"{\n\tuser(note: \"a\\b\/c\b\f\r\u0041\uD800\") {\n  id\n}\n}"}"#;
    let m2: GraphQlQueryMetrics = engine.analyze_json_payload(escaped);
    assert_eq!(m2.get_violation(), None);
    assert_eq!(m2.get_max_depth(), 2);
    let no_query_obj: &[u8] = br#"{"operationName":"Persisted"}"#;
    assert_eq!(
        engine.analyze_json_payload(no_query_obj).get_violation(),
        None
    );
    let empty_obj: &[u8] = br#"{}"#;
    assert_eq!(engine.analyze_json_payload(empty_obj).get_violation(), None);
    let batch_ok: &[u8] = br#"[{"query":"{ a { b } }"},{"query":"{ c { d { e } } }"}]"#;
    let mb: GraphQlQueryMetrics = engine.analyze_json_payload(batch_ok);
    assert_eq!(mb.get_violation(), None);
    assert_eq!(mb.get_batch_operations(), 2);
    assert_eq!(mb.get_max_depth(), 3);
    let batch_over: &[u8] = br#"[{"query":"{ a }"},{"query":"{ b }"},{"query":"{ c }"}]"#;
    assert_eq!(
        engine.analyze_json_payload(batch_over).get_violation(),
        Some(GraphQlDepthViolation::MaxBatchOperationsExceeded)
    );
    let batch_op_fail: &[u8] =
        br#"[{"query":"{ a }"},{"query":"{ __schema { types { name } } }"}]"#;
    assert_eq!(
        engine.analyze_json_payload(batch_op_fail).get_violation(),
        Some(GraphQlDepthViolation::IntrospectionBlocked)
    );
    let mut batch_tok_cfg: GraphQlDepthConfig = cfg.clone();
    batch_tok_cfg.set_max_tokens(12);
    batch_tok_cfg.set_max_root_fields(0);
    batch_tok_cfg.set_max_total_fields(0);
    batch_tok_cfg.set_max_complexity(0);
    let batch_tok_eng: GraphQlDepthEngine = GraphQlDepthEngine::new(batch_tok_cfg).unwrap();
    let batch_agg_tokens: &[u8] =
        br#"[{"query":"{ a1 a2 a3 a4 a5 a6 }"},{"query":"{ b1 b2 b3 b4 b5 b6 }"}]"#;
    assert_eq!(
        batch_tok_eng
            .analyze_json_payload(batch_agg_tokens)
            .get_violation(),
        Some(GraphQlDepthViolation::MaxTokensExceeded)
    );
    let mut batch_agg_alias_cfg: GraphQlDepthConfig = cfg.clone();
    batch_agg_alias_cfg.set_max_tokens(500);
    batch_agg_alias_cfg.set_max_aliases(3);
    let batch_alias_eng: GraphQlDepthEngine = GraphQlDepthEngine::new(batch_agg_alias_cfg).unwrap();
    let batch_agg_alias: &[u8] = br#"[{"query":"{ x1: a x2: a }"},{"query":"{ x3: a x4: a }"}]"#;
    assert_eq!(
        batch_alias_eng
            .analyze_json_payload(batch_agg_alias)
            .get_violation(),
        Some(GraphQlDepthViolation::MaxAliasesExceeded)
    );
    let batch_cyclic: &[u8] = br#"[{"query":"query { ...A } fragment A on T { ...A }"}]"#;
    assert_eq!(
        engine.analyze_json_payload(batch_cyclic).get_violation(),
        Some(GraphQlDepthViolation::CyclicFragmentDetected)
    );
    for bad_json in [
        b"".as_slice(),
        b"123",
        b"{bad}",
        b"{\"query\" 1}",
        b"{\"query\":\"{ a }\" trailing}",
        b"{\"query\":\"\\x\"}",
        b"{\"query\":\"\\u12\"}",
        b"{\"query\":\"\\uZZZZ\"}",
        b"{\"query\":\"unterminated",
        b"{\"query\":\"abc\\",
        b"{\"a\":",
        b"{\"a\":{",
        b"{\"a\":[",
        b"{\"a\": \"x\" \"b\": 1}",
        b"{\"a\":1",
        b"[]",
        b"[1]",
        b"[{bad}]",
        b"[{\"query\":\"{ a }\"}",
        b"[{\"query\":\"{ a }\"} 2]",
        b"[{\"query\":\"{ a }\"},",
    ] {
        let m: GraphQlQueryMetrics = engine.analyze_json_payload(bad_json);
        assert_eq!(
            m.get_violation(),
            Some(GraphQlDepthViolation::MalformedQuery)
        );
    }
    let mut tiny_json_cfg: GraphQlDepthConfig = cfg.clone();
    tiny_json_cfg.set_max_query_bytes(16);
    let tiny_json_eng: GraphQlDepthEngine = GraphQlDepthEngine::new(tiny_json_cfg).unwrap();
    assert_eq!(
        tiny_json_eng.analyze_json_payload(single).get_violation(),
        Some(GraphQlDepthViolation::MaxQueryBytesExceeded)
    );
    let mut lenient_cfg: GraphQlDepthConfig = cfg;
    lenient_cfg.set_reject_malformed(false);
    let lenient_eng: GraphQlDepthEngine = GraphQlDepthEngine::new(lenient_cfg).unwrap();
    for bad_json in [
        b"".as_slice(),
        b"123",
        b"{bad}",
        b"{\"query\":\"{ a }\" trailing}",
        b"{\"query\":\"\\x\"}",
        b"[]",
        b"[1]",
        b"[{bad}]",
        b"[{\"query\":\"{ a }\"}",
        b"[{\"query\":\"{ a }\"} 2]",
        b"[{\"query\":\"{ a }\"},",
    ] {
        assert_eq!(
            lenient_eng.analyze_json_payload(bad_json).get_violation(),
            None
        );
    }
    let mut raw_unescape_out: Vec<u8> = Vec::new();
    assert!(unescape_json_into(b"hello\"world", &mut raw_unescape_out));
    assert!(!unescape_json_into(b"abc\\", &mut raw_unescape_out));
    assert_eq!(decode_hex_nibble(b'a'), Some(10));
    assert_eq!(decode_hex_nibble(b'F'), Some(15));
    assert_eq!(decode_hex_nibble(b'g'), None);
    assert!(skip_json_value(b",", 0).is_none());
}

#[test]
fn test_http_evaluation_response_headers_keep_alive_and_large_maps() {
    let mut cfg: GraphQlDepthConfig = GraphQlDepthConfig::strict_public_api();
    cfg.set_max_depth(3);
    cfg.set_emit_headers(true);
    let engine: GraphQlDepthEngine = GraphQlDepthEngine::new(cfg.clone()).unwrap();
    let mut ctx: Context = build_post_context(
        "/graphql",
        Some("application/json; charset=utf-8"),
        br#"{"query":"{ user { id } }"}"#,
    );
    ctx.set_attribute("unrelated.key", 123u32);
    let s1: GraphQlDepthSummary = engine.evaluate_request(&mut ctx);
    assert_eq!(s1.get_decision(), GraphQlDepthDecision::Allowed);
    assert_eq!(s1.get_max_depth(), 2);
    assert_eq!(GraphQlDepthPlugin::get_summary(&ctx), Some(s1));
    ctx.get_mut_response().set_header("x-unrelated", "keep");
    engine.apply_response(&mut ctx);
    assert_eq!(
        ctx.get_response()
            .try_get_header_back(HEADER_X_GRAPHQL_DEPTH)
            .as_deref(),
        Some("2")
    );
    assert_eq!(
        ctx.get_response()
            .try_get_header_back(HEADER_X_GRAPHQL_DECISION)
            .as_deref(),
        Some(DECISION_ALLOWED)
    );
    ctx.get_mut_request()
        .set_body(br#"{"query":"{ user { profile { bio } } }"}"#.to_vec());
    let s2: GraphQlDepthSummary = engine.evaluate_request(&mut ctx);
    assert_eq!(s2.get_max_depth(), 3);
    engine.apply_response(&mut ctx);
    assert_eq!(
        ctx.get_response()
            .try_get_header_back(HEADER_X_GRAPHQL_DEPTH)
            .as_deref(),
        Some("3")
    );
    let cloned_arc: ArcAnySendSync =
        Arc::clone(ctx.get_attributes().get(ATTR_SUMMARY_MAP_KEY).unwrap());
    let s3: GraphQlDepthSummary = engine.evaluate_request(&mut ctx);
    assert_eq!(s3.get_max_depth(), 3);
    drop(cloned_arc);
    let mut empty_q_hdr: Context =
        build_post_context("/graphql", Some("application/graphql"), b"{ user { id } }");
    empty_q_hdr
        .get_mut_response()
        .get_mut_headers()
        .insert(String::from(HEADER_X_GRAPHQL_DEPTH), VecDeque::new());
    engine.evaluate_request(&mut empty_q_hdr);
    engine.apply_response(&mut empty_q_hdr);
    assert_eq!(
        empty_q_hdr
            .get_response()
            .try_get_header_back(HEADER_X_GRAPHQL_DEPTH)
            .as_deref(),
        Some("2")
    );
    let mut vendor_json_ctx: Context = build_post_context(
        "/graphql",
        Some("application/vnd.api+json"),
        br#"{"query":"{ a }"}"#,
    );
    assert_eq!(
        engine.evaluate_request(&mut vendor_json_ctx).get_decision(),
        GraphQlDepthDecision::Allowed
    );
    let mut no_ct_ctx: Context = build_post_context("/graphql", None, br#"{"query":"{ a }"}"#);
    assert_eq!(
        engine.evaluate_request(&mut no_ct_ctx).get_decision(),
        GraphQlDepthDecision::Allowed
    );
    let mut text_ct_ctx: Context = build_post_context("/graphql", Some("text/plain"), b"{ a }");
    assert_eq!(
        engine.evaluate_request(&mut text_ct_ctx).get_decision(),
        GraphQlDepthDecision::Skipped
    );
    let mut get_ok_ctx: Context = build_get_context("/graphql", Some("{ user { id } }"), false);
    assert_eq!(
        engine.evaluate_request(&mut get_ok_ctx).get_decision(),
        GraphQlDepthDecision::Allowed
    );
    let mut get_enc_ctx: Context =
        build_get_context("/graphql", Some("%7B+user+%7B+id+%7D+%7D"), true);
    assert_eq!(
        engine.evaluate_request(&mut get_enc_ctx).get_decision(),
        GraphQlDepthDecision::Allowed
    );
    let mut get_bad_pct: Context = build_get_context("/graphql", Some("%ZZ"), false);
    assert_eq!(
        engine.evaluate_request(&mut get_bad_pct).get_decision(),
        GraphQlDepthDecision::Blocked
    );
    let mut get_short_pct: Context = build_get_context("/graphql", Some("%2"), false);
    assert_eq!(
        engine.evaluate_request(&mut get_short_pct).get_decision(),
        GraphQlDepthDecision::Blocked
    );
    let mut get_bad_lo_pct: Context = build_get_context("/graphql", Some("%2Z"), false);
    assert_eq!(
        engine.evaluate_request(&mut get_bad_lo_pct).get_decision(),
        GraphQlDepthDecision::Blocked
    );
    let mut get_no_q_ctx: Context = build_get_context("/graphql", None, false);
    assert_eq!(
        engine.evaluate_request(&mut get_no_q_ctx).get_decision(),
        GraphQlDepthDecision::Skipped
    );
    let mut put_ctx: Context = Context::default();
    put_ctx.get_mut_request().set_method(Method::Put);
    put_ctx.get_mut_request().set_path(String::from("/graphql"));
    assert_eq!(
        engine.evaluate_request(&mut put_ctx).get_decision(),
        GraphQlDepthDecision::Skipped
    );
    let mut wrong_path_ctx: Context = build_post_context(
        "/rest/users",
        Some("application/json"),
        br#"{"query":"{ a }"}"#,
    );
    assert_eq!(
        engine.evaluate_request(&mut wrong_path_ctx).get_decision(),
        GraphQlDepthDecision::Skipped
    );
    let mut bypass_ctx: Context = build_post_context(
        "/graphql",
        Some("application/json"),
        br#"{"query":"{ a { b { c { d } } } }"}"#,
    );
    bypass_ctx.set_attribute("other.attr", 1u8);
    GraphQlDepthPlugin::bypass_request(&mut bypass_ctx);
    GraphQlDepthPlugin::bypass_request(&mut bypass_ctx);
    let sb: GraphQlDepthSummary = engine.evaluate_request(&mut bypass_ctx);
    assert_eq!(sb.get_decision(), GraphQlDepthDecision::Bypassed);
    assert!(sb.get_bypassed());
    engine.apply_response(&mut bypass_ctx);
    assert!(
        bypass_ctx
            .get_response()
            .try_get_header_back(HEADER_X_GRAPHQL_DEPTH)
            .is_none()
    );
    let mut no_summary_ctx: Context = Context::default();
    engine.apply_response(&mut no_summary_ctx);
    assert!(GraphQlDepthPlugin::get_summary(&no_summary_ctx).is_none());
    let mut skip_summary_ctx: Context = Context::default();
    store_summary_reusing_slot(
        &mut skip_summary_ctx,
        GraphQlDepthSummary {
            decision: GraphQlDepthDecision::Skipped,
            ..GraphQlDepthSummary::default()
        },
    );
    engine.apply_response(&mut skip_summary_ctx);
    assert_eq!(
        decision_label(GraphQlDepthDecision::Bypassed),
        DECISION_BYPASSED
    );
    assert_eq!(
        decision_label(GraphQlDepthDecision::Skipped),
        DECISION_SKIPPED
    );
    assert_eq!(
        decision_label(GraphQlDepthDecision::Blocked),
        DECISION_BLOCKED
    );
    let mut large_ctx: Context = build_post_context(
        "/graphql",
        Some("application/json"),
        br#"{"query":"{ a }"}"#,
    );
    for i in 0..24 {
        add_req_header(large_ctx.get_mut_request(), &format!("x-extra-{i}"), "v");
        large_ctx
            .get_mut_response()
            .set_header(format!("x-resp-{i}"), "v");
        large_ctx.set_attribute(format!("extra.attr.{i}"), i);
    }
    assert_eq!(
        engine.evaluate_request(&mut large_ctx).get_decision(),
        GraphQlDepthDecision::Allowed
    );
    assert!(GraphQlDepthPlugin::get_summary(&large_ctx).is_some());
    engine.apply_response(&mut large_ctx);
    GraphQlDepthPlugin::bypass_request(&mut large_ctx);
    assert_eq!(
        engine.evaluate_request(&mut large_ctx).get_decision(),
        GraphQlDepthDecision::Bypassed
    );
    let mut tag_cfg: GraphQlDepthConfig = cfg.clone();
    tag_cfg.set_action(GraphQlDepthAction::TagOnly);
    tag_cfg.set_emit_headers(false);
    let tag_eng: GraphQlDepthEngine = GraphQlDepthEngine::new(tag_cfg).unwrap();
    let mut tag_ctx: Context = build_post_context(
        "/graphql",
        Some("application/json"),
        br#"{"query":"{ a { b { c { d } } } }"}"#,
    );
    assert_eq!(
        tag_eng.evaluate_request(&mut tag_ctx).get_decision(),
        GraphQlDepthDecision::Tagged
    );
    tag_eng.apply_response(&mut tag_ctx);
    assert_eq!(
        tag_ctx
            .get_response()
            .try_get_header_back(HEADER_X_GRAPHQL_DECISION)
            .as_deref(),
        Some(DECISION_TAGGED)
    );
    let mut mon_cfg: GraphQlDepthConfig = cfg.clone();
    mon_cfg.set_monitor_only(true);
    let mon_eng: GraphQlDepthEngine = GraphQlDepthEngine::new(mon_cfg).unwrap();
    let mut mon_ctx: Context = build_post_context(
        "/graphql",
        Some("application/json"),
        br#"{"query":"{ a { b { c { d } } } }"}"#,
    );
    assert_eq!(
        mon_eng.evaluate_request(&mut mon_ctx).get_decision(),
        GraphQlDepthDecision::Monitored
    );
    mon_eng.apply_response(&mut mon_ctx);
    assert_eq!(
        mon_ctx
            .get_response()
            .try_get_header_back(HEADER_X_GRAPHQL_DECISION)
            .as_deref(),
        Some(DECISION_MONITORED)
    );
    let mut dis_cfg: GraphQlDepthConfig = cfg.clone();
    dis_cfg.set_enabled(false);
    let dis_eng: GraphQlDepthEngine = GraphQlDepthEngine::new(dis_cfg).unwrap();
    let mut dis_ctx: Context = build_post_context(
        "/graphql",
        Some("application/json"),
        br#"{"query":"{ a }"}"#,
    );
    assert_eq!(
        dis_eng.evaluate_request(&mut dis_ctx).get_decision(),
        GraphQlDepthDecision::Skipped
    );
    dis_eng.apply_response(&mut dis_ctx);
    let mut no_emit_cfg: GraphQlDepthConfig = cfg.clone();
    no_emit_cfg.set_emit_headers(false);
    let no_emit_eng: GraphQlDepthEngine = GraphQlDepthEngine::new(no_emit_cfg).unwrap();
    no_emit_eng.apply_response(&mut ctx);
    let mut tiny_get_cfg: GraphQlDepthConfig = cfg.clone();
    tiny_get_cfg.set_max_query_bytes(16);
    tiny_get_cfg.set_reject_malformed(false);
    let tiny_get_eng: GraphQlDepthEngine = GraphQlDepthEngine::new(tiny_get_cfg).unwrap();
    let mut get_big: Context =
        build_get_context("/graphql", Some("{ very_long_query_exceeding_16 }"), false);
    assert_eq!(
        tiny_get_eng.evaluate_request(&mut get_big).get_violation(),
        Some(GraphQlDepthViolation::MaxQueryBytesExceeded)
    );
    let mut get_bad_lenient: Context = build_get_context("/graphql", Some("%ZZ"), false);
    assert_eq!(
        tiny_get_eng
            .evaluate_request(&mut get_bad_lenient)
            .get_violation(),
        None
    );
    let stats: GraphQlDepthStats = engine.stats();
    assert!(stats.get_total_requests() > 0);
    assert!(stats.get_allowed() > 0);
    assert!(stats.get_skipped() > 0);
    assert!(stats.get_bypassed() > 0);
    assert!(stats.get_blocked() > 0);
    let mut all_v_ctx: Context = build_post_context(
        "/graphql",
        Some("application/json"),
        br#"{"query":"{ a }"}"#,
    );
    for idx in 0..VIOLATION_VARIANT_COUNT {
        let v: GraphQlDepthViolation = violation_from_index(idx);
        engine.inner.record_violation(engine.inner.stripe(), v);
    }
    let stats_all: GraphQlDepthStats = engine.stats();
    assert!(stats_all.get_violations_depth() >= 1);
    assert!(stats_all.get_violations_complexity() >= 1);
    assert!(stats_all.get_violations_aliases() >= 1);
    assert!(stats_all.get_violations_directives() >= 1);
    assert!(stats_all.get_violations_root_fields() >= 1);
    assert!(stats_all.get_violations_total_fields() >= 1);
    assert!(stats_all.get_violations_batch() >= 1);
    assert!(stats_all.get_violations_introspection() >= 1);
    assert!(stats_all.get_violations_tokens() >= 1);
    assert!(stats_all.get_violations_query_bytes() >= 1);
    assert!(stats_all.get_violations_cyclic_fragment() >= 1);
    assert!(stats_all.get_violations_malformed() >= 1);
    store_pending_reject_reusing_slot(&mut all_v_ctx, GraphQlDepthViolation::MaxDepthExceeded);
    store_pending_reject_reusing_slot(&mut all_v_ctx, GraphQlDepthViolation::MaxAliasesExceeded);
    assert_eq!(
        take_pending_reject_reusing_slot(&mut all_v_ctx),
        Some(GraphQlDepthViolation::MaxAliasesExceeded)
    );
    assert_eq!(take_pending_reject_reusing_slot(&mut all_v_ctx), None);
    let shared_pending: ArcAnySendSync = Arc::clone(
        all_v_ctx
            .get_attributes()
            .get(ATTR_REJECT_PENDING_MAP_KEY)
            .unwrap(),
    );
    store_pending_reject_reusing_slot(&mut all_v_ctx, GraphQlDepthViolation::MaxTokensExceeded);
    let shared_pending2: ArcAnySendSync = Arc::clone(
        all_v_ctx
            .get_attributes()
            .get(ATTR_REJECT_PENDING_MAP_KEY)
            .unwrap(),
    );
    assert_eq!(
        take_pending_reject_reusing_slot(&mut all_v_ctx),
        Some(GraphQlDepthViolation::MaxTokensExceeded)
    );
    drop(shared_pending);
    drop(shared_pending2);
    let mut large_pending_ctx: Context = Context::default();
    for i in 0..24 {
        large_pending_ctx.set_attribute(format!("p.attr.{i}"), i);
    }
    store_pending_reject_reusing_slot(
        &mut large_pending_ctx,
        GraphQlDepthViolation::IntrospectionBlocked,
    );
    assert_eq!(
        take_pending_reject_reusing_slot(&mut large_pending_ctx),
        Some(GraphQlDepthViolation::IntrospectionBlocked)
    );
    let mut no_pending_ctx: Context = Context::default();
    no_pending_ctx.set_attribute("unrelated.only", 1u8);
    assert!(!is_request_bypassed(&no_pending_ctx));
    assert!(read_summary_attr(&no_pending_ctx).is_none());
    assert_eq!(take_pending_reject_reusing_slot(&mut no_pending_ctx), None);
    store_summary_reusing_slot(&mut no_pending_ctx, GraphQlDepthSummary::default());
    store_pending_reject_reusing_slot(&mut no_pending_ctx, GraphQlDepthViolation::MaxDepthExceeded);
    let mut only_other_hdrs: ResponseHeaders = ResponseHeaders::default();
    only_other_hdrs.insert("x-unrelated".to_owned(), VecDeque::from(["1".to_owned()]));
    upsert_response_header_fast(&mut only_other_hdrs, HEADER_X_GRAPHQL_DEPTH, "3");
    let mut only_other_req_hdrs: RequestHeaders = RequestHeaders::default();
    only_other_req_hdrs.insert("x-unrelated".to_owned(), VecDeque::from(["1".to_owned()]));
    assert!(get_content_type_fast(&only_other_req_hdrs).is_none());
}

#[tokio::test]
async fn test_wire_rejection_and_plugin_hooks_lifecycle() {
    assert!(!GraphQlDepthPlugin::is_initialized());
    assert!(GraphQlDepthPlugin::engine().is_none());
    assert!(GraphQlDepthPlugin::stats().is_none());
    let (mut dummy_stream, _dummy_client): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut uninit_ctx: Context = build_post_context(
        "/graphql",
        Some("application/json"),
        br#"{"query":"{ a }"}"#,
    );
    assert_eq!(
        GraphQlDepthRequestHook::try_handle_sync(&mut dummy_stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let req_hook_u: GraphQlDepthRequestHook =
        GraphQlDepthRequestHook::new(&mut dummy_stream, &mut uninit_ctx).await;
    assert_eq!(
        req_hook_u.handle(&mut dummy_stream, &mut uninit_ctx).await,
        Status::Continue
    );
    assert_eq!(
        GraphQlDepthResponseHook::try_handle_sync(&mut dummy_stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let resp_hook_u: GraphQlDepthResponseHook =
        GraphQlDepthResponseHook::new(&mut dummy_stream, &mut uninit_ctx).await;
    assert_eq!(
        resp_hook_u.handle(&mut dummy_stream, &mut uninit_ctx).await,
        Status::Continue
    );
    let mut cfg: GraphQlDepthConfig = GraphQlDepthConfig::strict_public_api();
    cfg.set_max_depth(2);
    cfg.set_max_query_bytes(64);
    let eng: GraphQlDepthEngine = GraphQlDepthPlugin::init(cfg.clone()).unwrap();
    assert!(GraphQlDepthPlugin::is_initialized());
    assert!(GraphQlDepthPlugin::engine().is_some());
    assert!(GraphQlDepthPlugin::stats().is_some());
    assert_eq!(
        GraphQlDepthPlugin::init(cfg).err(),
        Some(GraphQlDepthError::AlreadyInitialized)
    );
    let mut ok_ctx: Context = build_post_context(
        "/graphql",
        Some("application/json"),
        br#"{"query":"{ a { b } }"}"#,
    );
    assert_eq!(
        GraphQlDepthRequestHook::try_handle_sync(&mut dummy_stream, &mut ok_ctx),
        Some(Status::Continue)
    );
    let req_hook_ok: GraphQlDepthRequestHook =
        GraphQlDepthRequestHook::new(&mut dummy_stream, &mut ok_ctx).await;
    assert_eq!(
        req_hook_ok.handle(&mut dummy_stream, &mut ok_ctx).await,
        Status::Continue
    );
    assert_eq!(
        GraphQlDepthResponseHook::try_handle_sync(&mut dummy_stream, &mut ok_ctx),
        Some(Status::Continue)
    );
    let resp_hook_ok: GraphQlDepthResponseHook =
        GraphQlDepthResponseHook::new(&mut dummy_stream, &mut ok_ctx).await;
    assert_eq!(
        resp_hook_ok.handle(&mut dummy_stream, &mut ok_ctx).await,
        Status::Continue
    );
    let (mut stream_full, client_full): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut rej_ctx: Context = build_post_context(
        "/graphql",
        Some("application/json"),
        br#"{"query":"{ a { b { c } } }"}"#,
    );
    assert_eq!(
        GraphQlDepthRequestHook::try_handle_sync(&mut stream_full, &mut rej_ctx),
        None
    );
    let req_hook_rej: GraphQlDepthRequestHook =
        GraphQlDepthRequestHook::new(&mut stream_full, &mut rej_ctx).await;
    assert_eq!(
        req_hook_rej.handle(&mut stream_full, &mut rej_ctx).await,
        Status::Reject
    );
    let text_full: String = read_wire_chunk(client_full).await;
    assert!(text_full.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    assert!(text_full.contains("GRAPHQL_DEPTH_LIMIT"));
    let (mut stream_head, client_head): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut head_ctx: Context = build_get_context(
        "/graphql",
        Some("{ a { b { c { d { e { f { g { h { i { j { k { l } } } } } } } } } } } }"),
        true,
    );
    let req_hook_head: GraphQlDepthRequestHook =
        GraphQlDepthRequestHook::new(&mut stream_head, &mut head_ctx).await;
    assert_eq!(
        req_hook_head.handle(&mut stream_head, &mut head_ctx).await,
        Status::Reject
    );
    let text_head: String = read_wire_chunk(client_head).await;
    assert!(text_head.starts_with("HTTP/1.1 413 Payload Too Large\r\n"));
    assert!(text_head.ends_with("\r\n\r\n"));
    let (mut stream_h2, _client_h2): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut h2_ctx: Context = build_post_context(
        "/graphql",
        Some("application/json"),
        br#"{"query":"{ a { b { c } } }"}"#,
    );
    h2_ctx.get_mut_request().set_version(HttpVersion::Http2);
    eng.inner
        .emit_rejection(
            &mut stream_h2,
            &mut h2_ctx,
            GraphQlDepthViolation::MaxDepthExceeded,
        )
        .await;
    assert_eq!(h2_ctx.get_response().get_status_code(), 400);
    assert!(!h2_ctx.get_response().get_body().is_empty());
    let (mut stream_h2_head, _client_h2_head): (Stream, TcpStream) =
        make_connected_stream_pair().await;
    let mut h2_head_ctx: Context = build_get_context("/graphql", Some("{ a { b { c } } }"), true);
    h2_head_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http2);
    eng.inner
        .emit_rejection(
            &mut stream_h2_head,
            &mut h2_head_ctx,
            GraphQlDepthViolation::MaxQueryBytesExceeded,
        )
        .await;
    assert_eq!(h2_head_ctx.get_response().get_status_code(), 413);
    assert!(h2_head_ctx.get_response().get_body().is_empty());
    let (mut stream_h1_hdr, _client_h1_hdr): (Stream, TcpStream) =
        make_connected_stream_pair().await;
    let mut h1_hdr_ctx: Context = build_post_context(
        "/graphql",
        Some("application/json"),
        br#"{"query":"{ a { b { c } } }"}"#,
    );
    h1_hdr_ctx.get_mut_response().set_header("x-preset", "1");
    eng.inner
        .emit_rejection(
            &mut stream_h1_hdr,
            &mut h1_hdr_ctx,
            GraphQlDepthViolation::MaxDepthExceeded,
        )
        .await;
    assert_eq!(h1_hdr_ctx.get_response().get_status_code(), 400);
}

#[test]
fn test_remaining_edge_branches_for_full_coverage() {
    for idx in 0..VIOLATION_VARIANT_COUNT {
        let v: GraphQlDepthViolation = violation_from_index(idx);
        assert_eq!(violation_index(v), idx);
    }
    assert!(!path_matches_segment_prefix("/a", "/api/graphql"));
    assert_eq!(skip_gql_ws_simd(b"                ", 0), 16);
    assert_eq!(skip_gql_ws_simd(b"\r\n\t,x", 0), 4);
    assert_eq!(skip_gql_string(b"\"\"\"abc\"\"\"", 0), Some(9));
    assert_eq!(skip_gql_string(b"\"\"\"abc\\x\"\"\"", 0), Some(11));
    assert_eq!(skip_gql_string(b"\"\"\"abc\\", 0), None);
    assert_eq!(skip_gql_string(b"\"\"\"abc\"", 0), None);
    assert_eq!(skip_gql_string(b"\"\"", 0), Some(2));
    assert_eq!(scan_gql_number_end(b"1E2", 0), 3);
    assert!(!is_blocked_introspection_field(b"__other_meta", false));
    assert!(!is_blocked_introspection_field(b"__typename", true));
    let mut cfg: GraphQlDepthConfig = GraphQlDepthConfig::strict_public_api();
    cfg.set_max_depth(10);
    cfg.set_max_complexity(500);
    cfg.set_max_total_fields(200);
    cfg.set_max_tokens(500);
    let eng: GraphQlDepthEngine = GraphQlDepthEngine::new(cfg.clone()).unwrap();
    let trans_intro: GraphQlQueryMetrics = eng.analyze_query(
        "query { ...F1 ...Missing } fragment F1 on Q { deep { d2 { d3 } } ...F2 } fragment F2 on Q { __schema { queryType { name } } sibling }",
    );
    assert_eq!(
        trans_intro.get_violation(),
        Some(GraphQlDepthViolation::IntrospectionBlocked)
    );
    let multi_frag_lookup: GraphQlQueryMetrics = eng.analyze_query(
        "query { ...F2 ...NoSuch } fragment F1 on Q { a b } fragment F2 on Q { c d }",
    );
    assert_eq!(multi_frag_lookup.get_violation(), None);
    let input_obj_in_list: GraphQlQueryMetrics =
        eng.analyze_query("{ user(filter: [{ key: \"v\" }], x: [1]) { id } }");
    assert_eq!(input_obj_in_list.get_violation(), None);
    let at_in_args: GraphQlQueryMetrics = eng.analyze_query("{ user(x: @y, a: [z]) { id } }");
    assert_eq!(at_in_args.get_violation(), None);
    let spread_outside_sel: GraphQlQueryMetrics = eng.analyze_query("...Top { a }");
    assert_eq!(spread_outside_sel.get_violation(), None);
    let bad_unclosed_paren: GraphQlQueryMetrics = eng.analyze_query("{ user(a: 1 { id } }");
    assert_eq!(
        bad_unclosed_paren.get_violation(),
        Some(GraphQlDepthViolation::MalformedQuery)
    );
    let bad_unclosed_bracket: GraphQlQueryMetrics = eng.analyze_query("{ user(a: [1) { id } }");
    assert_eq!(
        bad_unclosed_bracket.get_violation(),
        Some(GraphQlDepthViolation::MalformedQuery)
    );
    let bad_unclosed_input_obj: GraphQlQueryMetrics = eng.analyze_query("{ user(a: {k: 1) }");
    assert_eq!(
        bad_unclosed_input_obj.get_violation(),
        Some(GraphQlDepthViolation::MalformedQuery)
    );
    let bad_alias_eof: GraphQlQueryMetrics = eng.analyze_query("{ a:");
    assert_eq!(
        bad_alias_eof.get_violation(),
        Some(GraphQlDepthViolation::MalformedQuery)
    );
    let bad_dots_eof: GraphQlQueryMetrics = eng.analyze_query("{ ...");
    assert_eq!(
        bad_dots_eof.get_violation(),
        Some(GraphQlDepthViolation::MalformedQuery)
    );
    let bad_frag_eof: GraphQlQueryMetrics = eng.analyze_query("query { ...NoFrag }");
    assert_eq!(bad_frag_eof.get_violation(), None);
    let json_escaped_key: GraphQlQueryMetrics =
        eng.analyze_json_payload(br#"{"\u0061":1,"query":"{ id }"}"#);
    assert_eq!(json_escaped_key.get_violation(), None);
    let json_trailing: GraphQlQueryMetrics =
        eng.analyze_json_payload(br#"{"query":"{ id }"} trailing"#);
    assert_eq!(
        json_trailing.get_violation(),
        Some(GraphQlDepthViolation::MalformedQuery)
    );
    let json_batch_missing_q: GraphQlQueryMetrics =
        eng.analyze_json_payload(br#"[{"operationName":"P"},{"query":"{ a }"}]"#);
    assert_eq!(json_batch_missing_q.get_violation(), None);
    let json_missing_val_after_colon: GraphQlQueryMetrics = eng.analyze_json_payload(br#"{"a": }"#);
    assert_eq!(
        json_missing_val_after_colon.get_violation(),
        Some(GraphQlDepthViolation::MalformedQuery)
    );
    let json_unterminated_obj_key: GraphQlQueryMetrics = eng.analyze_json_payload(br#"{"a":1,"#);
    assert_eq!(
        json_unterminated_obj_key.get_violation(),
        Some(GraphQlDepthViolation::MalformedQuery)
    );
    let json_val_ws_term: GraphQlQueryMetrics =
        eng.analyze_json_payload(br#"{"a": 123 , "query": "{ id }"}"#);
    assert_eq!(json_val_ws_term.get_violation(), None);
    let json_val_array_term: GraphQlQueryMetrics =
        eng.analyze_json_payload(br#"{"a": [1, 2], "query": "{ id }"}"#);
    assert_eq!(json_val_array_term.get_violation(), None);
    let json_val_eof: GraphQlQueryMetrics = eng.analyze_json_payload(br#"{"a": 123"#);
    assert_eq!(
        json_val_eof.get_violation(),
        Some(GraphQlDepthViolation::MalformedQuery)
    );
    let mut lenient_cfg: GraphQlDepthConfig = cfg.clone();
    lenient_cfg.set_reject_malformed(false);
    let lenient_eng: GraphQlDepthEngine = GraphQlDepthEngine::new(lenient_cfg).unwrap();
    assert_eq!(
        lenient_eng
            .analyze_json_payload(br#"{"query":"{ id }"} trailing"#)
            .get_violation(),
        None
    );
    let mut no_ct_small_ctx: Context =
        build_post_context("/graphql", None, br#"{"query":"{ a }"}"#);
    add_req_header(no_ct_small_ctx.get_mut_request(), "x-other", "1");
    assert_eq!(
        eng.evaluate_request(&mut no_ct_small_ctx).get_decision(),
        GraphQlDepthDecision::Allowed
    );
    let mut short_ct_ctx: Context = build_post_context("/graphql", Some("a/b"), b"{ a }");
    assert_eq!(
        eng.evaluate_request(&mut short_ct_ctx).get_decision(),
        GraphQlDepthDecision::Skipped
    );
    let mut no_get_cfg: GraphQlDepthConfig = cfg.clone();
    no_get_cfg.set_allow_get_queries(false);
    let no_get_eng: GraphQlDepthEngine = GraphQlDepthEngine::new(no_get_cfg).unwrap();
    let mut get_dis_ctx: Context = build_get_context("/graphql", Some("{ a }"), false);
    assert_eq!(
        no_get_eng.evaluate_request(&mut get_dis_ctx).get_decision(),
        GraphQlDepthDecision::Skipped
    );
    let mut no_get_q_ctx: Context = build_get_context("/graphql", None, false);
    add_req_query(no_get_q_ctx.get_mut_request(), "other", "1");
    assert_eq!(
        eng.evaluate_request(&mut no_get_q_ctx).get_decision(),
        GraphQlDepthDecision::Skipped
    );
    let mut single_char_path: GraphQlDepthConfig = cfg;
    single_char_path.set_paths(vec![String::from("/graphql")]);
    single_char_path.set_path_prefixes(vec![String::from("/api")]);
    let path_eng: GraphQlDepthEngine = GraphQlDepthEngine::new(single_char_path).unwrap();
    assert!(!path_eng.inner.matches_path("x"));
    assert!(!path_eng.inner.matches_path("/"));
    assert!(!path_eng.inner.matches_path("/abc"));
    assert!(!path_eng.inner.matches_path("/gx"));
    assert!(!path_eng.inner.matches_path("/g123456"));
    let mut wrong_type_ctx: Context = Context::default();
    wrong_type_ctx
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(99u32));
    wrong_type_ctx
        .get_mut_attributes()
        .insert(ATTR_REJECT_PENDING_MAP_KEY.to_owned(), Arc::new(99u32));
    store_summary_reusing_slot(&mut wrong_type_ctx, GraphQlDepthSummary::default());
    store_pending_reject_reusing_slot(&mut wrong_type_ctx, GraphQlDepthViolation::MaxDepthExceeded);
    wrong_type_ctx
        .get_mut_attributes()
        .insert(ATTR_REJECT_PENDING_MAP_KEY.to_owned(), Arc::new(99u32));
    assert_eq!(take_pending_reject_reusing_slot(&mut wrong_type_ctx), None);
    let mut large_existing_ctx: Context = build_post_context(
        "/graphql",
        Some("application/json"),
        br#"{"query":"{ a }"}"#,
    );
    for i in 0..24 {
        large_existing_ctx.set_attribute(format!("k.{i}"), i);
    }
    store_summary_reusing_slot(&mut large_existing_ctx, GraphQlDepthSummary::default());
    store_summary_reusing_slot(&mut large_existing_ctx, GraphQlDepthSummary::default());
    store_pending_reject_reusing_slot(
        &mut large_existing_ctx,
        GraphQlDepthViolation::MaxDepthExceeded,
    );
    store_pending_reject_reusing_slot(
        &mut large_existing_ctx,
        GraphQlDepthViolation::MaxAliasesExceeded,
    );
    assert_eq!(
        take_pending_reject_reusing_slot(&mut large_existing_ctx),
        Some(GraphQlDepthViolation::MaxAliasesExceeded)
    );
    let mut missing_large_ctx: Context = Context::default();
    for i in 0..24 {
        missing_large_ctx.set_attribute(format!("m.{i}"), i);
    }
    assert!(read_summary_attr(&missing_large_ctx).is_none());
    assert!(!is_request_bypassed(&missing_large_ctx));
    assert!(take_pending_reject_reusing_slot(&mut missing_large_ctx).is_none());
    assert!(is_json_ws(b'\t'));
    assert!(is_json_ws(b'\r'));
    assert!(is_json_ws(b'\n'));
    assert_eq!(eng.analyze_query("{ a [@x] }").get_violation(), None);
    assert_eq!(
        eng.analyze_query("query Q(x: {k: 1)").get_violation(),
        Some(GraphQlDepthViolation::MalformedQuery)
    );
    assert_eq!(
        eng.analyze_json_payload(br#"{"query":"{ a }\n"}"#)
            .get_violation(),
        None
    );
    assert_eq!(skip_json_value(b"123]", 0), Some(3));
    assert_eq!(
        eng.analyze_json_payload(b"{").get_violation(),
        Some(GraphQlDepthViolation::MalformedQuery)
    );
    assert_eq!(
        eng.analyze_json_payload(b"{\"a\"").get_violation(),
        Some(GraphQlDepthViolation::MalformedQuery)
    );
    assert_eq!(
        eng.analyze_json_payload(b"{\"query\":").get_violation(),
        Some(GraphQlDepthViolation::MalformedQuery)
    );
    assert_eq!(
        eng.analyze_json_payload(b"{\"query\":null}")
            .get_violation(),
        None
    );
    assert_eq!(
        eng.analyze_json_payload(b"[").get_violation(),
        Some(GraphQlDepthViolation::MalformedQuery)
    );
    let mut get_plus_ctx: Context = build_get_context("/graphql", Some("{+user+{+id+}+}"), false);
    assert_eq!(
        eng.evaluate_request(&mut get_plus_ctx).get_decision(),
        GraphQlDepthDecision::Allowed
    );
    assert!(!path_eng.inner.matches_path("/xxxxxxx"));
    let ws32_query: String = format!("{}{{ a }}", " ".repeat(36));
    assert_eq!(eng.analyze_query(&ws32_query).get_violation(), None);
    let big_escaped_ok: Vec<u8> = format!(
        "{{\"query\":\"{}\\n{{ a }}\"}}",
        " ".repeat(QUERY_DECODE_STACK_CAP + 32)
    )
    .into_bytes();
    assert_eq!(
        eng.analyze_json_payload(&big_escaped_ok).get_violation(),
        None
    );
    let big_escaped_bad: Vec<u8> = format!(
        "{{\"query\":\"{}\\x\"}}",
        " ".repeat(QUERY_DECODE_STACK_CAP + 32)
    )
    .into_bytes();
    assert_eq!(
        eng.analyze_json_payload(&big_escaped_bad).get_violation(),
        Some(GraphQlDepthViolation::MalformedQuery)
    );
    assert_eq!(
        lenient_eng
            .analyze_json_payload(&big_escaped_bad)
            .get_violation(),
        None
    );
    let mut dummy_unesc: Vec<u8> = Vec::new();
    assert!(!unescape_json_into(b"abc\\", &mut dummy_unesc));
    assert!(unescape_json_into(b"a\"b", &mut dummy_unesc));
    let mut non_json_16_ctx: Context =
        build_post_context("/graphql", Some("application/xml1"), b"{ a }");
    assert_eq!(
        eng.evaluate_request(&mut non_json_16_ctx).get_decision(),
        GraphQlDepthDecision::Skipped
    );
    let mut hdr_small: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> =
        hdr_small.insert("x-other".to_owned(), VecDeque::from(["1".to_owned()]));
    let _: Option<VecDeque<String>> = hdr_small.insert(
        "x-same-len-15ch".to_owned(),
        VecDeque::from(["1".to_owned()]),
    );
    write_depth_response_headers(&mut hdr_small, "1", "2", "0", "allowed");
    upsert_response_header_fast(&mut hdr_small, "x-graphql-violation", "v1");
    upsert_response_header_fast(&mut hdr_small, "x-graphql-violation", "v2");
    hdr_small.get_mut("x-graphql-violation").unwrap().clear();
    upsert_response_header_fast(&mut hdr_small, "x-graphql-violation", "v3");
    let mut hdr_big: ResponseHeaders = ResponseHeaders::default();
    for idx in 0..20usize {
        let _: Option<VecDeque<String>> =
            hdr_big.insert(format!("x-pad-{idx}"), VecDeque::from(["v".to_owned()]));
    }
    write_depth_response_headers(&mut hdr_big, "2", "4", "0", "allowed");
    write_depth_response_headers(&mut hdr_big, "2", "4", "0", "allowed");
    hdr_big
        .get_mut(HEADER_X_GRAPHQL_COMPLEXITY)
        .unwrap()
        .clear();
    write_depth_response_headers(&mut hdr_big, "9", "10", "1", "monitored");
    upsert_response_header_fast(&mut hdr_big, "x-graphql-violation", "big");
    upsert_response_header_fast(&mut hdr_big, "x-graphql-violation", "big2");
}
