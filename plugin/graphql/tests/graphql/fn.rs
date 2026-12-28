use super::*;

#[test]
fn test_graphql_query_mutation_alias_variables_and_dos_caps() {
    let plugin: GraphqlPlugin = GraphqlPlugin::new(
        GraphqlConfig::default()
            .with_max_depth(3)
            .with_max_fields(10),
    )
    .with_query("user", |args: &GraphqlFieldArgs| {
        let id: i64 = args.arg_i64("id").unwrap_or(0);
        Ok(json!({ "id": id, "name": "Alice", "secret": "hidden" }))
    })
    .with_mutation("ping", |args: &GraphqlFieldArgs| {
        let msg: &str = args.arg_str("msg").unwrap_or("pong");
        Ok(json!(msg))
    });
    let mut vars: Map<String, Value> = Map::new();
    let _: Option<Value> = vars.insert("uid".to_owned(), json!(7));
    let req: GraphqlRequest = GraphqlRequest {
        query: "query GetUser($uid: Int) { profile: user(id: $uid) { id name } }".to_owned(),
        operation_name: Some("GetUser".to_owned()),
        variables: vars,
    };
    let res: GraphqlResponse = plugin.execute(&req, true);
    assert!(res.get_errors().is_empty());
    assert_eq!(
        res.try_get_data().as_ref().unwrap(),
        &json!({ "profile": { "id": 7, "name": "Alice" } })
    );
    let get_mut: GraphqlRequest = GraphqlRequest {
        query: "mutation { ping(msg: \"hi\") }".to_owned(),
        operation_name: None,
        variables: Map::new(),
    };
    assert!(!plugin.execute(&get_mut, false).get_errors().is_empty());
    assert_eq!(
        plugin
            .execute(&get_mut, true)
            .try_get_data()
            .as_ref()
            .unwrap(),
        &json!({ "ping": "hi" })
    );
    let deep: GraphqlRequest = GraphqlRequest {
        query: "{ a { b { c { d } } } }".to_owned(),
        operation_name: None,
        variables: Map::new(),
    };
    assert!(!plugin.execute(&deep, true).get_errors().is_empty());
}

#[test]
fn test_graphql_ast_cache_reuses_template_across_variables_and_duplicate_aliases() {
    let plugin: GraphqlPlugin = GraphqlPlugin::new(GraphqlConfig::default()).with_query(
        "user",
        |args: &GraphqlFieldArgs| {
            let id: i64 = args.arg_i64("id").unwrap_or(0);
            Ok(json!({ "id": id, "name": "Alice", "secret": "hidden" }))
        },
    );
    let query: &str = "query GetUser($uid: Int) { profile: user(id: $uid) { a: id b: id name } }";
    let mut vars_one: Map<String, Value> = Map::new();
    let _: Option<Value> = vars_one.insert("uid".to_owned(), json!(1));
    let req_one: GraphqlRequest = GraphqlRequest {
        query: query.to_owned(),
        operation_name: Some("GetUser".to_owned()),
        variables: vars_one,
    };
    let res_one: GraphqlResponse = plugin.execute(&req_one, true);
    assert!(res_one.get_errors().is_empty());
    assert_eq!(
        res_one.try_get_data().as_ref().unwrap(),
        &json!({ "profile": { "a": 1, "b": 1, "name": "Alice" } })
    );
    let mut vars_two: Map<String, Value> = Map::new();
    let _: Option<Value> = vars_two.insert("uid".to_owned(), json!(2));
    let req_two: GraphqlRequest = GraphqlRequest {
        query: query.to_owned(),
        operation_name: Some("GetUser".to_owned()),
        variables: vars_two,
    };
    let res_two: GraphqlResponse = plugin.execute(&req_two, true);
    assert!(res_two.get_errors().is_empty());
    assert_eq!(
        res_two.try_get_data().as_ref().unwrap(),
        &json!({ "profile": { "a": 2, "b": 2, "name": "Alice" } })
    );
    let mut post_req: Request = Request::default();
    post_req
        .set_method(Method::Post)
        .set_path("/graphql".to_owned())
        .set_body(
            br#"{"query":"query GetUser($uid: Int) { profile: user(id: $uid) { id name } }","variables":{"uid":9}}"#
                .to_vec(),
        );
    let (post_status, post_body): (HttpStatus, Vec<u8>) = plugin.handle_http_request(&post_req);
    assert_eq!(post_status, HttpStatus::Ok);
    let post_parsed: Value = from_slice(&post_body).unwrap();
    assert_eq!(
        post_parsed["data"],
        json!({ "profile": { "id": 9, "name": "Alice" } })
    );
    let mut bad_post: Request = Request::default();
    bad_post
        .set_method(Method::Post)
        .set_path("/graphql".to_owned())
        .set_body(b"{bad json".to_vec());
    let (bad_status, bad_body): (HttpStatus, Vec<u8>) = plugin.handle_http_request(&bad_post);
    assert_eq!(bad_status, HttpStatus::BadRequest);
    let bad_parsed: Value = from_slice(&bad_body).unwrap();
    assert!(!bad_parsed["errors"].as_array().unwrap().is_empty());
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

#[test]
fn test_graphql_parser_values_trivia_errors_and_materialize() {
    let mut vars: Map<String, Value> = Map::new();
    let _: Option<Value> = vars.insert("x".to_owned(), json!(10));
    let parsed: ParsedOperation = GraphqlPlugin::parse_graphql_document(
        "query _Op($x: Int = (1)) { # comment\n _a, b: field_1(s: \"\", esc: \"a\\\"\\\\\\n\\r\\t\\x\", arr: [1, 2], darr: [1, $x, 3], obj: { k: -5, f1: 1.5e+2, f2: 2E-1, b1: true, b2: false, n: null, en: ACTIVE }, dobj: { k: 1, v: $x, z: 2 }) { id } }",
        &vars,
        8,
        32,
    )
    .unwrap();
    assert_eq!(parsed.get_kind(), OperationKind::Query);
    assert_eq!(parsed.get_name(), "_Op");
    assert_eq!(parsed.get_selections()[0].response_key(), "_a");
    assert_eq!(parsed.get_selections()[1].response_key(), "b");
    let static_only: ParsedOperation = GraphqlPlugin::parse_graphql_document(
        "{ a(k: 1, b: \"hi\") { sub } } # eof comment",
        &vars,
        8,
        32,
    )
    .unwrap();
    assert_eq!(static_only.get_selections()[0].response_key(), "a");
    let mut pos: usize = 0;
    let num_eof: CachedArgValue =
        parse_value_with(&CachedGraphqlBuilder, b"42", &mut pos, 4).unwrap();
    assert!(matches!(num_eof, CachedArgValue::Static(_)));
    let mut bad_utf8_pos: usize = 0;
    let _: CachedArgValue =
        parse_value_with(&CachedGraphqlBuilder, b"\"\xff\"", &mut bad_utf8_pos, 4).unwrap();
    let mut bad_utf8_esc_pos: usize = 0;
    let _: CachedArgValue = parse_value_with(
        &CachedGraphqlBuilder,
        b"\"\xff\\n\"",
        &mut bad_utf8_esc_pos,
        4,
    )
    .unwrap();
    let mut dbl_esc_pos: usize = 0;
    let _: CachedArgValue =
        parse_value_with(&CachedGraphqlBuilder, b"\"\\\\n\"", &mut dbl_esc_pos, 4).unwrap();
    let mut ident_eof: usize = 0;
    assert_eq!(parse_ident(b"abc", &mut ident_eof).as_deref(), Some("abc"));
    assert!(parse_ident(b"   ", &mut ident_eof).is_none());
    let mut non_ident: usize = 0;
    assert!(parse_ident(b"9abc", &mut non_ident).is_none());
    let mut eof_trivia: usize = 0;
    skip_trivia(b"   ", &mut eof_trivia);
    assert_eq!(eof_trivia, 3usize);
    let mut eof_comment: usize = 0;
    skip_trivia(b"# eof", &mut eof_comment);
    assert_eq!(eof_comment, 5usize);
    let invalid_queries: [&str; 26] = [
        "   ",
        "123",
        "subscription { a }",
        "query",
        "query Foo",
        "query Foo x",
        "query Q($a: Int",
        "{ a",
        "{ a b c }",
        "{ 1 }",
        "{ a: 1 }",
        "{ a(",
        "{ a(1: 2) }",
        "{ a(x",
        "{ a(x 1) }",
        "{ a(x: ",
        "{ a(x: $1) }",
        "{ a(x: \"unterminated",
        "{ a(x: \"trailing\\",
        "{ a(x: [1",
        "{ a(x: [[[1]]]) }",
        "{ a(x: {",
        "{ a(x: { 1: 2 }) }",
        "{ a(x: { k",
        "{ a(x: { k 1 }) }",
        "{ a(x: @) }",
    ];
    for q in invalid_queries {
        assert!(GraphqlPlugin::parse_graphql_document(q, &vars, 2, 2).is_err());
    }
    for bad_num in ["{ a(x: 1..2) }", "{ a(x: 1e999) }", "{ a(x: -) }"] {
        assert!(GraphqlPlugin::parse_graphql_document(bad_num, &vars, 4, 4).is_err());
    }
}

#[test]
fn test_graphql_execution_projection_http_and_ast_cache_edges() {
    let mut cfg: GraphqlConfig = GraphqlConfig::default()
        .with_endpoint("/gql")
        .with_max_depth(6)
        .with_max_fields(200);
    cfg.set_max_query_bytes(4_096);
    let plugin: GraphqlPlugin = GraphqlPlugin::new(cfg)
        .with_query("items", |args: &GraphqlFieldArgs| {
            let _: &Map<String, Value> = args.get_variables();
            let _: Option<&Value> = args.arg("arr");
            let _: Option<&Value> = args.arg("obj");
            Ok(json!([
                { "id": 1, "secret": "s1" },
                { "id": 2, "secret": "s2" }
            ]))
        })
        .with_query("scalar", |_: &GraphqlFieldArgs| Ok(json!(42)))
        .with_query("fail", |_: &GraphqlFieldArgs| {
            Err("resolver failed".to_owned())
        });
    assert_eq!(plugin.endpoint(), "/gql");
    let mut vars: Map<String, Value> = Map::new();
    let _: Option<Value> = vars.insert("v".to_owned(), json!(99));
    let req: GraphqlRequest = GraphqlRequest {
        query: "query { items(a: 1, sarr: [1, 2], sobj: { x: 1 }, arr: [1, $v, 2], obj: { a: 1, b: $v, c: 2 }, c: 2) { id } scalar { id } fail unknownField }".to_owned(),
        operation_name: None,
        variables: vars,
    };
    let resp: GraphqlResponse = plugin.execute(&req, true);
    assert_eq!(resp.get_errors().len(), 2usize);
    assert_eq!(
        resp.try_get_data().as_ref().unwrap()["items"],
        json!([{ "id": 1 }, { "id": 2 }])
    );
    assert_eq!(resp.try_get_data().as_ref().unwrap()["scalar"], json!(42));
    let mut tiny_cfg: GraphqlConfig = GraphqlConfig::default();
    tiny_cfg.set_max_query_bytes(5);
    tiny_cfg.set_allow_get(false);
    let tiny_plugin: GraphqlPlugin = GraphqlPlugin::new(tiny_cfg);
    let too_big: GraphqlResponse = tiny_plugin.execute(&req, true);
    assert!(!too_big.get_errors().is_empty());
    let mut post_no_vars: Request = Request::default();
    post_no_vars
        .set_method(Method::Post)
        .set_path("/gql".to_owned())
        .set_body(br#"{"query":"{ scalar }"}"#.to_vec());
    let (s_post, _): (HttpStatus, Vec<u8>) = plugin.handle_http_request(&post_no_vars);
    assert_eq!(s_post, HttpStatus::Ok);
    let mut get_missing_q: Request = Request::default();
    get_missing_q
        .set_method(Method::Get)
        .set_path("/gql".to_owned());
    let (s_get_miss, _): (HttpStatus, Vec<u8>) = plugin.handle_http_request(&get_missing_q);
    assert_eq!(s_get_miss, HttpStatus::BadRequest);
    let mut get_ok: Request = Request::default();
    get_ok.set_method(Method::Get).set_path("/gql".to_owned());
    let mut q_vals: VecDeque<String> = VecDeque::with_capacity(1);
    q_vals.push_back("{ scalar }".to_owned());
    let _: Option<VecDeque<String>> = get_ok.get_mut_querys().insert("query".to_owned(), q_vals);
    let (s_get_ok, _): (HttpStatus, Vec<u8>) = plugin.handle_http_request(&get_ok);
    assert_eq!(s_get_ok, HttpStatus::Ok);
    let (s_get_disallowed, _): (HttpStatus, Vec<u8>) = tiny_plugin.handle_http_request(&get_ok);
    assert_eq!(s_get_disallowed, HttpStatus::MethodNotAllowed);
    let mut tiny_wire: Vec<u8> = Vec::new();
    assert_eq!(
        tiny_plugin.handle_http_request_into(&get_ok, &mut tiny_wire),
        HttpStatus::MethodNotAllowed
    );
    let mut put_req: Request = Request::default();
    put_req.set_method(Method::Put).set_path("/gql".to_owned());
    let (s_put, _): (HttpStatus, Vec<u8>) = plugin.handle_http_request(&put_req);
    assert_eq!(s_put, HttpStatus::MethodNotAllowed);
    for idx in 0..1_200usize {
        let q: String = format!("{{ f{idx}: scalar }}");
        let _: Arc<CachedOperation> = plugin.ast_cache.get_or_parse(&q, 4, 4).unwrap();
    }
    let race_cache: Arc<GraphqlAstCache> = Arc::new(GraphqlAstCache::new());
    let dup_query: &str = "{ dup: scalar }";
    let dup_shard: usize = graphql_query_shard_index(dup_query);
    let first_ast: Arc<CachedOperation> = race_cache.get_or_parse(dup_query, 8, 128).unwrap();
    let dup_parsed: Arc<CachedOperation> =
        Arc::new(parse_cached_graphql_document(dup_query, 8, 128).unwrap());
    let winner_ast: Arc<CachedOperation> =
        race_cache.insert_cached_operation(dup_shard, dup_query, dup_parsed);
    assert!(Arc::ptr_eq(&first_ast, &winner_ast));
    for round in 0..4usize {
        let mut big_query: String = String::from("{ ");
        for f in 0..60usize {
            big_query.push_str(&format!("a{round}_{f}: scalar "));
        }
        big_query.push('}');
        let barrier: Arc<Barrier> = Arc::new(Barrier::new(6));
        let mut handles: Vec<thread::JoinHandle<()>> = Vec::with_capacity(6);
        for _ in 0..6usize {
            let c: Arc<GraphqlAstCache> = Arc::clone(&race_cache);
            let b: Arc<Barrier> = Arc::clone(&barrier);
            let q_clone: String = big_query.clone();
            handles.push(thread::spawn(move || {
                let _: BarrierWaitResult = b.wait();
                let _: Arc<CachedOperation> = c.get_or_parse(&q_clone, 8, 128).unwrap();
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
    }
    let poison_cache: Arc<GraphqlAstCache> = Arc::new(GraphqlAstCache::new());
    let target_query: &str = "{ scalar }";
    let shard_idx: usize = graphql_query_shard_index(target_query);
    let poison_clone: Arc<GraphqlAstCache> = Arc::clone(&poison_cache);
    let join_res: thread::Result<()> = thread::spawn(move || {
        let _guard: RwLockWriteGuard<'_, AstCacheShardState> =
            poison_clone.shards[shard_idx].state.write().unwrap();
        panic!("poison shard");
    })
    .join();
    assert!(join_res.is_err());
    let _: Arc<CachedOperation> = poison_cache.get_or_parse(target_query, 4, 4).unwrap();
}

#[tokio::test]
async fn test_graphql_global_singleton_and_hook() {
    let (mut stream, _client): (Stream, TcpStream) = make_test_stream().await;
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(Method::Post)
        .set_path("/graphql".to_owned());
    assert!(GraphqlPlugin::get().is_none());
    assert_eq!(
        GraphqlHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let uninit_hook: GraphqlHook = GraphqlHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        uninit_hook.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let plugin: GraphqlPlugin = GraphqlPlugin::new(GraphqlConfig::default())
        .with_query("ping", |_: &GraphqlFieldArgs| Ok(json!("pong")));
    let _: &GraphqlPlugin = GraphqlPlugin::init(plugin);
    assert!(GraphqlPlugin::get().is_some());
    let mut other_ctx: Context = Context::default();
    other_ctx.get_mut_request().set_path("/other".to_owned());
    assert_eq!(
        GraphqlHook::try_handle_sync(&mut stream, &mut other_ctx),
        Some(Status::Continue)
    );
    let other_hook: GraphqlHook = GraphqlHook::new(&mut stream, &mut other_ctx).await;
    assert_eq!(
        other_hook.handle(&mut stream, &mut other_ctx).await,
        Status::Continue
    );
    let mut gql_ctx: Context = Context::default();
    gql_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/graphql".to_owned())
        .set_body(br#"{"query":"{ ping }"}"#.to_vec());
    assert_eq!(
        GraphqlHook::try_handle_sync(&mut stream, &mut gql_ctx),
        None
    );
    let gql_hook: GraphqlHook = GraphqlHook::new(&mut stream, &mut gql_ctx).await;
    assert_eq!(
        gql_hook.handle(&mut stream, &mut gql_ctx).await,
        Status::Reject
    );
    let mut gql_h2_ctx: Context = Context::default();
    gql_h2_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_method(Method::Post)
        .set_path("/graphql".to_owned())
        .set_body(br#"{"query":"{ ping }"}"#.to_vec());
    let gql_h2_hook: GraphqlHook = GraphqlHook::new(&mut stream, &mut gql_h2_ctx).await;
    assert_eq!(
        gql_h2_hook.handle(&mut stream, &mut gql_h2_ctx).await,
        Status::Reject
    );
    let mut gql_head_ctx: Context = Context::default();
    gql_head_ctx
        .get_mut_request()
        .set_method(Method::Head)
        .set_path("/graphql".to_owned());
    let gql_head_hook: GraphqlHook = GraphqlHook::new(&mut stream, &mut gql_head_ctx).await;
    assert_eq!(
        gql_head_hook.handle(&mut stream, &mut gql_head_ctx).await,
        Status::Reject
    );
    let mut gql_bad_ctx: Context = Context::default();
    gql_bad_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/graphql".to_owned())
        .set_body(b"not-json".to_vec());
    let gql_bad_hook: GraphqlHook = GraphqlHook::new(&mut stream, &mut gql_bad_ctx).await;
    assert_eq!(
        gql_bad_hook.handle(&mut stream, &mut gql_bad_ctx).await,
        Status::Reject
    );
    let mut gql_vars_ctx: Context = Context::default();
    gql_vars_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/graphql".to_owned())
        .set_body(br#"{"query":"{ ping }","variables":{"a":1}}"#.to_vec());
    let gql_vars_hook: GraphqlHook = GraphqlHook::new(&mut stream, &mut gql_vars_ctx).await;
    assert_eq!(
        gql_vars_hook.handle(&mut stream, &mut gql_vars_ctx).await,
        Status::Reject
    );
    let mut gql_get_miss: Context = Context::default();
    gql_get_miss
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/graphql".to_owned());
    let gql_get_miss_hook: GraphqlHook = GraphqlHook::new(&mut stream, &mut gql_get_miss).await;
    assert_eq!(
        gql_get_miss_hook
            .handle(&mut stream, &mut gql_get_miss)
            .await,
        Status::Reject
    );
    let mut gql_get_ok: Context = Context::default();
    gql_get_ok
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/graphql".to_owned());
    let mut qv: VecDeque<String> = VecDeque::with_capacity(1);
    qv.push_back("{ ping }".to_owned());
    let _: Option<VecDeque<String>> = gql_get_ok
        .get_mut_request()
        .get_mut_querys()
        .insert("query".to_owned(), qv);
    let gql_get_ok_hook: GraphqlHook = GraphqlHook::new(&mut stream, &mut gql_get_ok).await;
    assert_eq!(
        gql_get_ok_hook.handle(&mut stream, &mut gql_get_ok).await,
        Status::Reject
    );
    let mut gql_put: Context = Context::default();
    gql_put
        .get_mut_request()
        .set_method(Method::Put)
        .set_path("/graphql".to_owned());
    let gql_put_hook: GraphqlHook = GraphqlHook::new(&mut stream, &mut gql_put).await;
    assert_eq!(
        gql_put_hook.handle(&mut stream, &mut gql_put).await,
        Status::Reject
    );
    let mut trivia_pos: usize = 0;
    skip_trivia(
        b"                  , \t\r\n# a comment spanning well past sixteen bytes in length\n                  { a }",
        &mut trivia_pos,
    );
    assert_eq!(b"                  , \t\r\n# a comment spanning well past sixteen bytes in length\n                  { a }"[trivia_pos], b'{');
    let mut short_comment: usize = 0;
    skip_trivia(b"# short\n{ a }", &mut short_comment);
    assert_eq!(short_comment, 8usize);
    let mut long_eof_comment: usize = 0;
    skip_trivia(
        b"# long comment without newline spanning over sixteen bytes",
        &mut long_eof_comment,
    );
    assert_eq!(long_eof_comment, 58usize);
    let mut ws_only_long: usize = 0;
    skip_trivia(b"                                    ", &mut ws_only_long);
    assert_eq!(ws_only_long, 36usize);
    assert_eq!(
        find_quote_or_backslash(b"0123456789abcdef0123456789abcdef\"tail"),
        32usize
    );
    assert_eq!(
        find_quote_or_backslash(b"0123456789abcdef0123456789abcdef\\n"),
        32usize
    );
    assert_eq!(
        find_quote_or_backslash(b"0123456789abcdef0123456789abcdef"),
        32usize
    );
    let mut digits: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
    assert_eq!(format_u64_uninit(0, &mut digits), b"0");
    assert_eq!(format_u64_uninit(9, &mut digits), b"9");
    assert_eq!(format_u64_uninit(42, &mut digits), b"42");
    assert_eq!(format_u64_uninit(12345, &mut digits), b"12345");
    return_graphql_wire_buf(Vec::with_capacity(GRAPHQL_WIRE_POOL_MAX_CAP + 1));
    let mut pooled: Vec<Vec<u8>> = Vec::new();
    for _ in 0..(GRAPHQL_WIRE_POOL_MAX_BUFS + 2) {
        pooled.push(take_graphql_wire_buf());
    }
    for b in pooled {
        return_graphql_wire_buf(b);
    }
    let reused: Vec<u8> = take_graphql_wire_buf();
    return_graphql_wire_buf(reused);
}

#[test]
fn test_graphql_fast_post_envelope_and_single_field_writer() {
    assert_eq!(
        find_json_str_special(b"0123456789abcdef0123456789abcdef\"tail"),
        32usize
    );
    assert_eq!(
        find_json_str_special(b"0123456789abcdef0123456789abcdef\\n"),
        32usize
    );
    assert_eq!(find_json_str_special(b"0123456789abcdef\x01tail"), 16usize);
    assert_eq!(find_json_str_special(b"0123456789abcdef"), 16usize);
    assert_eq!(find_json_str_special(b"short\x01x"), 5usize);
    assert_eq!(find_json_str_special(b"short\\x"), 5usize);
    assert_eq!(find_json_str_special(b"short"), 5usize);
    assert_eq!(
        try_extract_fast_graphql_post(
            b" \t\r\n{ \"query\" : \"{ ping }\" , \"operationName\" : null , \"variables\" : null } "
        ),
        Some(("{ ping }", None))
    );
    assert_eq!(
        try_extract_fast_graphql_post(
            br#"{"operationName":"Op","variables":{},"query":"{ ping }"}"#
        ),
        Some(("{ ping }", None))
    );
    let (q_vars, vars_map): (&str, Option<Map<String, Value>>) = try_extract_fast_graphql_post(
        br#"{"variables":{"a":1,"neg":-42,"min":-9223372036854775808,"f":1.5,"s":"ok","t":true,"fa":false,"n":null},"query":"a"}"#,
    )
    .unwrap();
    assert_eq!(q_vars, "a");
    let vars_unwrapped: Map<String, Value> = vars_map.unwrap();
    assert_eq!(vars_unwrapped.get("a").and_then(Value::as_u64), Some(1));
    assert_eq!(vars_unwrapped.get("neg").and_then(Value::as_i64), Some(-42));
    assert_eq!(
        vars_unwrapped.get("min").and_then(Value::as_i64),
        Some(i64::MIN)
    );
    assert_eq!(vars_unwrapped.get("f").and_then(Value::as_f64), Some(1.5));
    assert_eq!(vars_unwrapped.get("s").and_then(Value::as_str), Some("ok"));
    assert_eq!(vars_unwrapped.get("t").and_then(Value::as_bool), Some(true));
    assert_eq!(
        vars_unwrapped.get("fa").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(vars_unwrapped.get("n"), Some(&Value::Null));
    assert!(try_extract_fast_graphql_post(b"").is_none());
    assert!(try_extract_fast_graphql_post(b"{").is_none());
    assert!(try_extract_fast_graphql_post(b"[]").is_none());
    assert!(try_extract_fast_graphql_post(b"{}").is_none());
    assert!(try_extract_fast_graphql_post(b"{\"query\"").is_none());
    assert!(try_extract_fast_graphql_post(b"{\"query\" \"x\"}").is_none());
    assert!(try_extract_fast_graphql_post(b"{\"query\":\"a\",\"query\":\"b\"}").is_none());
    assert!(try_extract_fast_graphql_post(b"{\"operationName\":123,\"query\":\"a\"}").is_none());
    assert!(
        try_extract_fast_graphql_post(b"{\"variables\":{\"a\":{\"nested\":1}},\"query\":\"a\"}")
            .is_none()
    );
    assert!(
        try_extract_fast_graphql_post(b"{\"variables\":{},\"variables\":{},\"query\":\"a\"}")
            .is_none()
    );
    assert!(try_extract_fast_graphql_post(b"{\"variables\":123,\"query\":\"a\"}").is_none());
    assert!(try_extract_fast_graphql_post(b"{\"variables\":").is_none());
    assert!(try_extract_fast_graphql_post(b"{\"variables\":{").is_none());
    assert!(try_extract_fast_graphql_post(b"{\"unknown\":\"x\",\"query\":\"a\"}").is_none());
    assert!(try_extract_fast_graphql_post(b"{\"query\":\"a\"").is_none());
    assert!(try_extract_fast_graphql_post(b"{\"query\":\"a\"} extra").is_none());
    assert!(try_extract_fast_graphql_post(b"{\"query\":\"a\" 1}").is_none());
    assert!(try_extract_fast_graphql_post(b"{\"query\":\"a\\nb\"}").is_none());
    assert!(try_extract_fast_graphql_post(b"{\"query\":\"unterminated").is_none());
    assert!(
        try_extract_fast_graphql_post(&[
            b'{', b'"', b'q', b'u', b'e', b'r', b'y', b'"', b':', b'"', 0xff, b'"', b'}'
        ])
        .is_none()
    );
    let plugin: GraphqlPlugin = GraphqlPlugin::new(GraphqlConfig::default().with_max_depth(4))
        .with_query("ping", |args: &GraphqlFieldArgs| {
            if let Some(v) = args.arg_str("fail")
                && v == "yes"
            {
                return Err("boom".to_owned());
            }
            Ok(Value::String(
                args.arg_str("msg").unwrap_or("pong").to_owned(),
            ))
        })
        .with_mutation("set", |_: &GraphqlFieldArgs| Ok(Value::Bool(true)));
    let mut req_post_fast: Request = Request::default();
    req_post_fast
        .set_method(Method::Post)
        .set_body(br#"{"query":"{ ping }"}"#.to_vec());
    let (st_ok, body_ok): (HttpStatus, Vec<u8>) = plugin.handle_http_request(&req_post_fast);
    assert_eq!(st_ok, HttpStatus::Ok);
    assert_eq!(body_ok, br#"{"data":{"ping":"pong"}}"#);
    let mut req_mut: Request = Request::default();
    req_mut
        .set_method(Method::Post)
        .set_body(br#"{"query":"mutation { set }"}"#.to_vec());
    let (st_mut, body_mut): (HttpStatus, Vec<u8>) = plugin.handle_http_request(&req_mut);
    assert_eq!(st_mut, HttpStatus::Ok);
    assert_eq!(body_mut, br#"{"data":{"set":true}}"#);
    let mut req_vars: Request = Request::default();
    req_vars.set_method(Method::Post).set_body(
        br#"{"query":"query($m: String) { ping(msg: $m) }","variables":{"m":"hi"}}"#.to_vec(),
    );
    let (st_v, body_v): (HttpStatus, Vec<u8>) = plugin.handle_http_request(&req_vars);
    assert_eq!(st_v, HttpStatus::Ok);
    assert_eq!(body_v, br#"{"data":{"ping":"hi"}}"#);
    let mut req_err: Request = Request::default();
    req_err
        .set_method(Method::Post)
        .set_body(br#"{"query":"{ ping(fail: \"yes\") }"}"#.to_vec());
    let (st_e, body_e): (HttpStatus, Vec<u8>) = plugin.handle_http_request(&req_err);
    assert_eq!(st_e, HttpStatus::Ok);
    assert!(from_utf8(&body_e).unwrap().contains("boom"));
    let mut req_unknown: Request = Request::default();
    req_unknown
        .set_method(Method::Post)
        .set_body(br#"{"query":"{ missing }"}"#.to_vec());
    let (_, body_u): (HttpStatus, Vec<u8>) = plugin.handle_http_request(&req_unknown);
    assert!(
        from_utf8(&body_u)
            .unwrap()
            .contains("unknown GraphQL field")
    );
    let mut req_multi: Request = Request::default();
    req_multi
        .set_method(Method::Post)
        .set_body(br#"{"query":"{ a: ping b: ping }"}"#.to_vec());
    let (_, body_m): (HttpStatus, Vec<u8>) = plugin.handle_http_request(&req_multi);
    assert_eq!(body_m, br#"{"data":{"a":"pong","b":"pong"}}"#);
    let mut req_get_mut: Request = Request::default();
    req_get_mut.set_method(Method::Get).get_mut_querys().insert(
        QUERY_PARAM_KEY.to_owned(),
        VecDeque::from(["mutation { set }".to_owned()]),
    );
    let (_, body_gm): (HttpStatus, Vec<u8>) = plugin.handle_http_request(&req_get_mut);
    assert!(from_utf8(&body_gm).unwrap().contains(ERR_GET_MUTATION));
    let mut req_syntax: Request = Request::default();
    req_syntax
        .set_method(Method::Post)
        .set_body(br#"{"query":"{ broken"}"#.to_vec());
    let (_, body_syn): (HttpStatus, Vec<u8>) = plugin.handle_http_request(&req_syntax);
    assert!(from_utf8(&body_syn).unwrap().contains("errors"));
    let huge_query: String = format!(
        "{{\"query\":\"{}\"}}",
        "a".repeat(DEFAULT_MAX_QUERY_BYTES + 10)
    );
    let mut req_huge: Request = Request::default();
    req_huge
        .set_method(Method::Post)
        .set_body(huge_query.into_bytes());
    let (_, body_h): (HttpStatus, Vec<u8>) = plugin.handle_http_request(&req_huge);
    assert!(from_utf8(&body_h).unwrap().contains(ERR_QUERY_TOO_LARGE));
    let rich_plugin: GraphqlPlugin = GraphqlPlugin::new(GraphqlConfig::default())
        .with_query("ping", |args: &GraphqlFieldArgs| {
            Ok(json!(args.arg_str("msg").unwrap_or("pong")))
        })
        .with_query("user", |_: &GraphqlFieldArgs| {
            Ok(json!({ "id": 1, "name": "Alice", "secret": "x" }))
        })
        .with_query("users", |_: &GraphqlFieldArgs| {
            Ok(json!([
                { "id": 1, "name": "A" },
                { "id": 2, "name": "B" }
            ]))
        })
        .with_query("scalar", |_: &GraphqlFieldArgs| Ok(json!(7)))
        .with_query("fail", |_: &GraphqlFieldArgs| Err("err1".to_owned()));
    let mut dup_root_req: Request = Request::default();
    dup_root_req
        .set_method(Method::Post)
        .set_body(br#"{"query":"{ a: ping a: scalar }"}"#.to_vec());
    let (st_dr, body_dr): (HttpStatus, Vec<u8>) = rich_plugin.handle_http_request(&dup_root_req);
    assert_eq!(st_dr, HttpStatus::Ok);
    assert_eq!(body_dr, br#"{"data":{"a":7}}"#);
    let mut empty_sel_req: Request = Request::default();
    empty_sel_req
        .set_method(Method::Post)
        .set_body(br#"{"query":"{ }"}"#.to_vec());
    let (st_es, body_es): (HttpStatus, Vec<u8>) = rich_plugin.handle_http_request(&empty_sel_req);
    assert_eq!(st_es, HttpStatus::Ok);
    assert_eq!(body_es, br#"{"data":{}}"#);
    let mut proj_req: Request = Request::default();
    proj_req.set_method(Method::Post).set_body(
        br#"{"query":"{ user { id name } u2: user { a: id b: id } u3: user { k: id k: name } users { id } scalar { id } fail missing }"}"#
            .to_vec(),
    );
    let (st_pr, body_pr): (HttpStatus, Vec<u8>) = rich_plugin.handle_http_request(&proj_req);
    assert_eq!(st_pr, HttpStatus::Ok);
    let parsed_pr: Value = from_slice(&body_pr).unwrap();
    assert_eq!(
        parsed_pr["data"]["user"],
        json!({ "id": 1, "name": "Alice" })
    );
    assert_eq!(parsed_pr["data"]["u2"], json!({ "a": 1, "b": 1 }));
    assert_eq!(parsed_pr["data"]["u3"], json!({ "k": "Alice" }));
    assert_eq!(
        parsed_pr["data"]["users"],
        json!([{ "id": 1 }, { "id": 2 }])
    );
    assert_eq!(parsed_pr["data"]["scalar"], json!(7));
    assert_eq!(parsed_pr["errors"].as_array().unwrap().len(), 2usize);
    assert!(try_extract_fast_graphql_batch(b"").is_none());
    assert!(try_extract_fast_graphql_batch(b"{}").is_none());
    assert!(try_extract_fast_graphql_batch(b"[").is_none());
    assert!(try_extract_fast_graphql_batch(b"[]").is_none());
    assert!(try_extract_fast_graphql_batch(br#"[{"query":"{ ping }""#).is_none());
    assert!(try_extract_fast_graphql_batch(br#"[{"query":"{ ping }"}"#).is_none());
    assert!(try_extract_fast_graphql_batch(br#"[{"query":"{ ping }"} 1]"#).is_none());
    assert!(try_extract_fast_graphql_batch(br#"[{"query":"{ ping }"}] extra"#).is_none());
    let mut empty_post_req: Request = Request::default();
    empty_post_req.set_method(Method::Post).set_body(Vec::new());
    let (st_ep, _): (HttpStatus, Vec<u8>) = rich_plugin.handle_http_request(&empty_post_req);
    assert_eq!(st_ep, HttpStatus::BadRequest);
    let mut fast_batch_req: Request = Request::default();
    fast_batch_req
        .set_method(Method::Post)
        .set_body(br#"[{"query":"{ ping }"},{"query":"{ scalar }"}]"#.to_vec());
    let (st_fb, body_fb): (HttpStatus, Vec<u8>) = rich_plugin.handle_http_request(&fast_batch_req);
    assert_eq!(st_fb, HttpStatus::Ok);
    assert_eq!(
        body_fb,
        br#"[{"data":{"ping":"pong"}},{"data":{"scalar":7}}]"#
    );
    let mut vars_batch_req: Request = Request::default();
    vars_batch_req.set_method(Method::Post).set_body(
        br#"[{"query":"query($m: String) { ping(msg: $m) }","variables":{"m":"yo"}},{"query":"{ scalar }"}]"#
            .to_vec(),
    );
    let (st_vb, body_vb): (HttpStatus, Vec<u8>) = rich_plugin.handle_http_request(&vars_batch_req);
    assert_eq!(st_vb, HttpStatus::Ok);
    assert_eq!(
        body_vb,
        br#"[{"data":{"ping":"yo"}},{"data":{"scalar":7}}]"#
    );
    let mut empty_batch_req: Request = Request::default();
    empty_batch_req
        .set_method(Method::Post)
        .set_body(b"[]".to_vec());
    let (st_eb, _): (HttpStatus, Vec<u8>) = rich_plugin.handle_http_request(&empty_batch_req);
    assert_eq!(st_eb, HttpStatus::BadRequest);
    let mut bad_batch_req: Request = Request::default();
    bad_batch_req
        .set_method(Method::Post)
        .set_body(b"[{bad".to_vec());
    let (st_bb, _): (HttpStatus, Vec<u8>) = rich_plugin.handle_http_request(&bad_batch_req);
    assert_eq!(st_bb, HttpStatus::BadRequest);
    let mut fallback_batch_req: Request = Request::default();
    fallback_batch_req.set_method(Method::Post).set_body(
        br#"[{"query":"query($o: Object) { ping }","variables":{"o":{"k":1}}},{"query":"{ scalar }"}]"#
            .to_vec(),
    );
    let (st_fb2, body_fb2): (HttpStatus, Vec<u8>) =
        rich_plugin.handle_http_request(&fallback_batch_req);
    assert_eq!(st_fb2, HttpStatus::Ok);
    assert_eq!(
        body_fb2,
        br#"[{"data":{"ping":"pong"}},{"data":{"scalar":7}}]"#
    );
    let mut fallback_single_req: Request = Request::default();
    fallback_single_req
        .set_method(Method::Post)
        .set_body(br#"{"query":"{ ping }\n"}"#.to_vec());
    let (st_fs, _): (HttpStatus, Vec<u8>) = rich_plugin.handle_http_request(&fallback_single_req);
    assert_eq!(st_fs, HttpStatus::Ok);
    let mut fallback_nested_vars_req: Request = Request::default();
    fallback_nested_vars_req
        .set_method(Method::Post)
        .set_body(br#"{"query":"query($o: Object){ ping }","variables":{"o":{"k":1}}}"#.to_vec());
    let (st_fnv, _): (HttpStatus, Vec<u8>) =
        rich_plugin.handle_http_request(&fallback_nested_vars_req);
    assert_eq!(st_fnv, HttpStatus::Ok);
    let mut p0: usize = 0;
    assert!(parse_fast_json_scalar(b"", &mut p0).is_none());
    for bad_scalar in [
        b"tru".as_slice(),
        b"fal".as_slice(),
        b"nul".as_slice(),
        b"-".as_slice(),
        b"-x".as_slice(),
        b"01".as_slice(),
        b"-9223372036854775809".as_slice(),
        b"999999999999999999999999".as_slice(),
        b"1e+2".as_slice(),
        b"1E-2".as_slice(),
        b"1.2.3".as_slice(),
        b"[1]".as_slice(),
    ] {
        let mut p: usize = 0;
        let res: Option<Value> = parse_fast_json_scalar(bad_scalar, &mut p);
        if bad_scalar == b"1e+2" || bad_scalar == b"1E-2" {
            assert!(res.is_some());
        } else {
            let _: bool = res.is_some();
        }
    }
    let mut p_num: usize = 0;
    assert!(parse_fast_json_scalar(b"123", &mut p_num).is_some());
    for bad_vars in [
        b"{\"k\"".as_slice(),
        b"{\"k\" 1}".as_slice(),
        b"{\"k\":1".as_slice(),
        b"{\"k\":1 x}".as_slice(),
    ] {
        let mut p: usize = 0;
        assert!(parse_fast_json_flat_vars(bad_vars, &mut p).is_none());
    }
    let mut json_out: Vec<u8> = Vec::new();
    write_json_str_simd("", &mut json_out);
    assert_eq!(json_out, b"\"\"");
    json_out.clear();
    write_json_str_simd("\"\\\x08\x0c\n\r\t\x01ok", &mut json_out);
    assert_eq!(json_out, br#""\"\\\b\f\n\r\t\u0001ok""#);
    json_out.clear();
    write_json_value_fast(&Value::Null, &mut json_out);
    write_json_value_fast(&Value::Bool(true), &mut json_out);
    write_json_value_fast(&Value::Bool(false), &mut json_out);
    write_json_value_fast(&json!(-42), &mut json_out);
    write_json_value_fast(&json!(1.25), &mut json_out);
    write_json_value_fast(&json!([1, 2]), &mut json_out);
    assert_eq!(json_out, b"nulltruefalse-421.25[1,2]");
}

#[test]
fn graphql_simd_ident_and_json_str_branch_coverage() {
    let long_ident_mid: &[u8] = b"veryLongIdentifierNameExceeding32Bytes123456 { id }";
    let mut pos_mid: usize = 0;
    assert_eq!(
        parse_ident_bytes_at(long_ident_mid, &mut pos_mid),
        Some(b"veryLongIdentifierNameExceeding32Bytes123456".as_slice())
    );
    let long_ident_eof: &[u8] = b"veryLongIdentifierNameExceeding32BytesExactEnd";
    let mut pos_eof: usize = 0;
    assert_eq!(
        parse_ident_bytes_at(long_ident_eof, &mut pos_eof),
        Some(long_ident_eof)
    );
    let mut out_long: Vec<u8> = Vec::new();
    write_json_str_simd("0123456789abcdef\"quoted\\tail", &mut out_long);
    assert_eq!(out_long, br#""0123456789abcdef\"quoted\\tail""#);
    out_long.clear();
    write_json_str_simd("abc\"0123456789abcdef", &mut out_long);
    assert_eq!(out_long, br#""abc\"0123456789abcdef""#);
    let utf8_simd: &[u8] = "\"ab_caf\u{00e9}_0123456789012345\"            ".as_bytes();
    let mut p_utf8_simd: usize = 0;
    assert_eq!(
        parse_fast_json_str(utf8_simd, &mut p_utf8_simd),
        Some("ab_caf\u{00e9}_0123456789012345")
    );
    let utf8_simd_tail: &[u8] = "\"ab_caf\u{00e9}_012345678901\"".as_bytes();
    let mut p_utf8_tail: usize = 0;
    assert_eq!(
        parse_fast_json_str(utf8_simd_tail, &mut p_utf8_tail),
        Some("ab_caf\u{00e9}_012345678901")
    );
    let bad_utf8_simd: &[u8] = b"\"0123456789abcdef\xff\xfe\"               ";
    let mut p_bad_simd: usize = 0;
    assert_eq!(parse_fast_json_str(bad_utf8_simd, &mut p_bad_simd), None);
    let utf8_long: Vec<u8> = "\"0123456789abcdef_caf\u{00e9}_end\"".as_bytes().to_vec();
    let mut p_utf8: usize = 0;
    assert_eq!(
        parse_fast_json_str(&utf8_long, &mut p_utf8),
        Some("0123456789abcdef_caf\u{00e9}_end")
    );
    let mut bad_utf8_long: Vec<u8> = b"\"0123456789abcdef\xff\xfe\"".to_vec();
    let mut p_bad: usize = 0;
    assert_eq!(parse_fast_json_str(&bad_utf8_long, &mut p_bad), None);
    bad_utf8_long.clear();
    let mut p_esc_short: usize = 0;
    assert_eq!(
        parse_fast_json_str(b"\"abc\\ndef\"", &mut p_esc_short),
        None
    );
    let mut p_ctl_short: usize = 0;
    assert_eq!(parse_fast_json_str(b"\"abc\ndef\"", &mut p_ctl_short), None);
    let utf8_short: &[u8] = "\"caf\u{00e9}\"".as_bytes();
    let mut p_short_utf8: usize = 0;
    assert_eq!(
        parse_fast_json_str(utf8_short, &mut p_short_utf8),
        Some("caf\u{00e9}")
    );
}

#[test]
fn graphql_wave17_coverage_edges() {
    let mut digits: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
    assert_eq!(format_u64_uninit(5_000_000_000, &mut digits), b"5000000000");
    assert_eq!(skip_json_ws(b" \x01abc", 0), 1);

    let mut small_q: RequestQuerys = RequestQuerys::default();
    small_q.insert("other".to_owned(), VecDeque::from(["1".to_owned()]));
    assert_eq!(find_query_param(&small_q), None);
    let mut large_q: RequestQuerys = RequestQuerys::default();
    for idx in 0..24usize {
        large_q.insert(format!("k{idx}"), VecDeque::from([format!("v{idx}")]));
    }
    assert_eq!(find_query_param(&large_q), None);
    large_q.insert(
        QUERY_PARAM_KEY.to_owned(),
        VecDeque::from(["{ ping }".to_owned()]),
    );
    assert_eq!(find_query_param(&large_q), Some("{ ping }"));

    let plugin: GraphqlPlugin = GraphqlPlugin::new(GraphqlConfig::default()).with_query(
        "echoInt",
        |args: &GraphqlFieldArgs| {
            let v: i64 = args.arg_i64("n").unwrap_or(0);
            Ok(Value::from(v))
        },
    );
    let r_min: GraphqlResponse = plugin.execute(
        &GraphqlRequest {
            query: "{ echoInt(n: -9223372036854775808) }".to_owned(),
            operation_name: None,
            variables: Map::new(),
        },
        true,
    );
    assert!(r_min.get_errors().is_empty());
    let r_neg_ovf: GraphqlResponse = plugin.execute(
        &GraphqlRequest {
            query: "{ echoInt(n: -9223372036854775809) }".to_owned(),
            operation_name: None,
            variables: Map::new(),
        },
        true,
    );
    assert!(!r_neg_ovf.get_errors().is_empty());
    let r_pos_ovf: GraphqlResponse = plugin.execute(
        &GraphqlRequest {
            query: "{ echoInt(n: 9223372036854775808) }".to_owned(),
            operation_name: None,
            variables: Map::new(),
        },
        true,
    );
    assert!(!r_pos_ovf.get_errors().is_empty());
    let r_u64_ovf: GraphqlResponse = plugin.execute(
        &GraphqlRequest {
            query: "{ echoInt(n: 99999999999999999999999) }".to_owned(),
            operation_name: None,
            variables: Map::new(),
        },
        true,
    );
    assert!(!r_u64_ovf.get_errors().is_empty());
    let r_dash: GraphqlResponse = plugin.execute(
        &GraphqlRequest {
            query: "{ echoInt(n: -) }".to_owned(),
            operation_name: None,
            variables: Map::new(),
        },
        true,
    );
    assert!(!r_dash.get_errors().is_empty());

    let proj_miss_plugin: GraphqlPlugin = GraphqlPlugin::new(GraphqlConfig::default())
        .with_query("user", |_: &GraphqlFieldArgs| Ok(json!({ "id": 1 })))
        .with_query("user", |_: &GraphqlFieldArgs| Ok(json!({ "id": 2 })))
        .with_mutation("set", |_: &GraphqlFieldArgs| Ok(json!("ok")))
        .with_mutation("set", |_: &GraphqlFieldArgs| Ok(json!("ok2")));
    let mut pm_req: Request = Request::default();
    pm_req
        .set_method(Method::Post)
        .set_body(br#"{"query":"{ user { id absent } }"}"#.to_vec());
    let (pm_st, pm_body): (HttpStatus, Vec<u8>) = proj_miss_plugin.handle_http_request(&pm_req);
    assert_eq!(pm_st, HttpStatus::Ok);
    assert_eq!(pm_body, br#"{"data":{"user":{"id":2,"absent":null}}}"#);
    let _: Arc<CachedOperation> = proj_miss_plugin
        .ast_cache
        .get_or_parse("{ user { id } }", 8, 8)
        .unwrap();
    let _: Arc<CachedOperation> = proj_miss_plugin
        .ast_cache
        .get_or_parse("{ user { id } }", 8, 16)
        .unwrap();
    let mut mut_miss_req: Request = Request::default();
    mut_miss_req
        .set_method(Method::Post)
        .set_body(br#"{"query":"mutation { sat other }"}"#.to_vec());
    let (mm_st, _): (HttpStatus, Vec<u8>) = proj_miss_plugin.handle_http_request(&mut_miss_req);
    assert_eq!(mm_st, HttpStatus::Ok);

    let mut large_gql: GraphqlPlugin = GraphqlPlugin::new(GraphqlConfig::default());
    for idx in 0..18usize {
        large_gql = large_gql
            .with_query(format!("q{idx}"), move |_: &GraphqlFieldArgs| {
                Ok(json!(idx))
            })
            .with_mutation(format!("m{idx}"), move |_: &GraphqlFieldArgs| {
                Ok(json!(idx))
            });
    }
    let mut lq_req: Request = Request::default();
    lq_req
        .set_method(Method::Post)
        .set_body(br#"{"query":"{ q17 }"}"#.to_vec());
    let (lq_st, lq_body): (HttpStatus, Vec<u8>) = large_gql.handle_http_request(&lq_req);
    assert_eq!(lq_st, HttpStatus::Ok);
    assert_eq!(lq_body, br#"{"data":{"q17":17}}"#);
    let mut lm_req: Request = Request::default();
    lm_req
        .set_method(Method::Post)
        .set_body(br#"{"query":"mutation { m17 }"}"#.to_vec());
    let (lm_st, lm_body): (HttpStatus, Vec<u8>) = large_gql.handle_http_request(&lm_req);
    assert_eq!(lm_st, HttpStatus::Ok);
    assert_eq!(lm_body, br#"{"data":{"m17":17}}"#);
    assert_eq!(skip_ws_comma_run(b"", 0), 0);
    assert_eq!(skip_ws_comma_run(b" ", 0), 1);
    assert_eq!(skip_ws_comma_run(b"  ", 0), 2);
    assert_eq!(skip_ws_comma_run(b"a", 1), 1);
}
