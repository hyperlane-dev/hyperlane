use super::*;

fn make_request(method: Method, path: &str) -> Request {
    let mut req: Request = Request::default();
    req.set_method(method);
    req.set_path(path.to_owned());
    req.set_version(HttpVersion::Http1_1);
    req
}

fn add_header(req: &mut Request, key: &str, value: &str) {
    let mut vals: VecDeque<String> = VecDeque::new();
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_ascii_lowercase(), vals);
}

fn add_query(req: &mut Request, key: &str, value: &str) {
    let mut vals: VecDeque<String> = VecDeque::new();
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_querys().insert(key.to_owned(), vals);
}

#[test]
fn test_string_format_uuid_email_iso_date_alphanum() {
    let valid_uuid: &str = "550e8400-e29b-41d4-a716-446655440000";
    let valid_uuid_upper: &str = "550E8400-E29B-41D4-A716-446655440000";
    let bad_uuid_len: &str = "550e8400-e29b-41d4-a716-44665544000";
    let bad_uuid_dash: &str = "550e8400xe29b-41d4-a716-446655440000";
    let bad_uuid_hex: &str = "550e8400-e29b-41d4-a716-44665544000g";
    let rule_uuid: ParamRule = ParamRule::new("id")
        .with_required(true)
        .with_format(StringFormat::Uuid);
    let schema: RouteSchema = RouteSchema::exact("/fmt").with_query(rule_uuid);
    let plugin: ValidationPlugin =
        ValidationPlugin::new(ValidationConfig::default().with_route(schema));
    for candidate in [valid_uuid, valid_uuid_upper] {
        let mut req: Request = make_request(Method::Get, "/fmt");
        add_query(&mut req, "id", candidate);
        assert!(plugin.validate_request(&req).is_ok());
    }
    for bad in [bad_uuid_len, bad_uuid_dash, bad_uuid_hex] {
        let mut req: Request = make_request(Method::Get, "/fmt");
        add_query(&mut req, "id", bad);
        let err: ValidationFailure = plugin.validate_request(&req).unwrap_err();
        assert_eq!(err.get_kind(), ValidationErrorKind::Query);
        assert_eq!(err.get_status_code(), HttpStatus::BadRequest.code());
    }
    let rule_email: ParamRule = ParamRule::new("email")
        .with_required(true)
        .with_format(StringFormat::Email);
    let email_plugin: ValidationPlugin = ValidationPlugin::new(
        ValidationConfig::default().with_route(RouteSchema::exact("/email").with_query(rule_email)),
    );
    for ok_email in ["user@example.com", "a.b+tag@sub-1.example.co"] {
        let mut req: Request = make_request(Method::Get, "/email");
        add_query(&mut req, "email", ok_email);
        assert!(email_plugin.validate_request(&req).is_ok());
    }
    for bad_email in [
        "no-at-sign",
        "@example.com",
        "user@",
        "a@b@c.com",
        ".user@example.com",
        "user.@example.com",
        "us..er@example.com",
        "us er@example.com",
        "user@localhost",
        "user@-bad.com",
        "user@bad-.com",
        "user@bad..com",
        "user@bad_char.com",
    ] {
        let mut req: Request = make_request(Method::Get, "/email");
        add_query(&mut req, "email", bad_email);
        assert!(email_plugin.validate_request(&req).is_err());
    }
    let rule_date: ParamRule = ParamRule::new("d")
        .with_required(true)
        .with_format(StringFormat::IsoDate);
    let date_plugin: ValidationPlugin = ValidationPlugin::new(
        ValidationConfig::default().with_route(RouteSchema::exact("/date").with_query(rule_date)),
    );
    for ok_date in ["2024-02-29", "2000-02-29", "2026-04-30", "2026-12-31"] {
        let mut req: Request = make_request(Method::Get, "/date");
        add_query(&mut req, "d", ok_date);
        assert!(date_plugin.validate_request(&req).is_ok());
    }
    for bad_date in [
        "2026-2-01",
        "2026/02/01",
        "abcd-01-01",
        "2026-00-10",
        "2026-13-10",
        "2026-04-31",
        "2025-02-29",
        "1900-02-29",
        "2026-01-00",
        "2026-01-32",
    ] {
        let mut req: Request = make_request(Method::Get, "/date");
        add_query(&mut req, "d", bad_date);
        assert!(date_plugin.validate_request(&req).is_err());
    }
    let rule_an: ParamRule = ParamRule::new("code")
        .with_required(true)
        .with_format(StringFormat::AlphaNum);
    let an_plugin: ValidationPlugin = ValidationPlugin::new(
        ValidationConfig::default().with_route(RouteSchema::exact("/an").with_query(rule_an)),
    );
    let mut ok_req: Request = make_request(Method::Get, "/an");
    add_query(&mut ok_req, "code", "Abc123XYZ");
    assert!(an_plugin.validate_request(&ok_req).is_ok());
    for bad_an in ["", "abc-123", "abc 123"] {
        let mut req: Request = make_request(Method::Get, "/an");
        add_query(&mut req, "code", bad_an);
        assert!(an_plugin.validate_request(&req).is_err());
    }
}

#[test]
fn test_header_and_query_param_rules_all_constraints() {
    let hdr_rule: ParamRule = ParamRule::new("X-Api-Key")
        .with_required(true)
        .with_min_len(6)
        .with_max_len(20)
        .with_ascii_only(true)
        .with_prefix("key_")
        .with_suffix("_ok");
    let int_rule: ParamRule = ParamRule::new("limit")
        .with_required(false)
        .with_int_range(1, 100);
    let float_rule: ParamRule = ParamRule::new("score")
        .with_required(false)
        .with_float_range(0.0, 1.0);
    let enum_rule: ParamRule = ParamRule::new("env")
        .with_required(false)
        .with_allowed_values(["dev", "prod"]);
    let route: RouteSchema = RouteSchema::exact("/items")
        .with_header(hdr_rule)
        .with_query(int_rule)
        .with_query(float_rule)
        .with_query(enum_rule);
    let plugin: ValidationPlugin =
        ValidationPlugin::new(ValidationConfig::default().with_route(route));
    let missing_hdr: Request = make_request(Method::Get, "/items");
    let err_missing: ValidationFailure = plugin.validate_request(&missing_hdr).unwrap_err();
    assert_eq!(err_missing.get_kind(), ValidationErrorKind::Header);
    assert_eq!(err_missing.get_field(), "X-Api-Key");
    let mut short_hdr: Request = make_request(Method::Get, "/items");
    add_header(&mut short_hdr, "x-api-key", "key_");
    assert!(plugin.validate_request(&short_hdr).is_err());
    let mut long_hdr: Request = make_request(Method::Get, "/items");
    add_header(&mut long_hdr, "x-api-key", "key_01234567890123456789_ok");
    assert!(plugin.validate_request(&long_hdr).is_err());
    let mut non_ascii: Request = make_request(Method::Get, "/items");
    add_header(&mut non_ascii, "x-api-key", "key_é_ok");
    assert!(plugin.validate_request(&non_ascii).is_err());
    let mut bad_prefix: Request = make_request(Method::Get, "/items");
    add_header(&mut bad_prefix, "x-api-key", "bad_123_ok");
    assert!(plugin.validate_request(&bad_prefix).is_err());
    let mut bad_suffix: Request = make_request(Method::Get, "/items");
    add_header(&mut bad_suffix, "x-api-key", "key_123_no");
    assert!(plugin.validate_request(&bad_suffix).is_err());
    let mut ok_req: Request = make_request(Method::Get, "/items");
    add_header(&mut ok_req, "x-api-key", "key_123_ok");
    assert_eq!(plugin.validate_request(&ok_req), Ok(true));
    let mut bad_int: Request = ok_req.clone();
    add_query(&mut bad_int, "limit", "abc");
    assert_eq!(
        plugin.validate_request(&bad_int).unwrap_err().get_kind(),
        ValidationErrorKind::Query
    );
    let mut small_int: Request = ok_req.clone();
    add_query(&mut small_int, "limit", "0");
    assert!(plugin.validate_request(&small_int).is_err());
    let mut big_int: Request = ok_req.clone();
    add_query(&mut big_int, "limit", "101");
    assert!(plugin.validate_request(&big_int).is_err());
    let mut bad_float: Request = ok_req.clone();
    add_query(&mut bad_float, "score", "NaN");
    assert!(plugin.validate_request(&bad_float).is_err());
    let mut small_float: Request = ok_req.clone();
    add_query(&mut small_float, "score", "-0.1");
    assert!(plugin.validate_request(&small_float).is_err());
    let mut big_float: Request = ok_req.clone();
    add_query(&mut big_float, "score", "1.5");
    assert!(plugin.validate_request(&big_float).is_err());
    let mut bad_enum: Request = ok_req.clone();
    add_query(&mut bad_enum, "env", "staging");
    assert!(plugin.validate_request(&bad_enum).is_err());
    add_query(&mut ok_req, "limit", "50");
    add_query(&mut ok_req, "score", "0.75");
    add_query(&mut ok_req, "env", "prod");
    assert_eq!(plugin.validate_request(&ok_req), Ok(true));
}

#[test]
fn test_json_object_and_array_schema_zero_dom() {
    let body_schema: JsonBodySchema = JsonBodySchema::object()
        .with_required_body(true)
        .with_max_depth(8)
        .with_max_body_bytes(4096)
        .with_additional_properties(false)
        .with_property(
            JsonPropertyRule::new("name", JsonValueType::String)
                .with_required(true)
                .with_min_len(2)
                .with_max_len(32),
        )
        .with_property(
            JsonPropertyRule::new("email", JsonValueType::String)
                .with_required(false)
                .with_format(StringFormat::Email),
        )
        .with_property(
            JsonPropertyRule::new("role", JsonValueType::String)
                .with_allowed_values(["admin", "user"]),
        )
        .with_property(
            JsonPropertyRule::new("age", JsonValueType::Integer)
                .with_required(true)
                .with_num_range(0.0, 150.0),
        )
        .with_property(
            JsonPropertyRule::new("score", JsonValueType::Number).with_num_range(-10.0, 100.0),
        )
        .with_property(JsonPropertyRule::new("active", JsonValueType::Boolean))
        .with_property(
            JsonPropertyRule::new("tags", JsonValueType::Array)
                .with_min_len(1)
                .with_max_len(3),
        )
        .with_property(JsonPropertyRule::new("meta", JsonValueType::Object))
        .with_property(JsonPropertyRule::new("deleted_at", JsonValueType::Null))
        .with_property(JsonPropertyRule::new("extra", JsonValueType::Any));
    let route: RouteSchema = RouteSchema::exact("/users")
        .with_methods(vec![Method::Post])
        .with_json_body(body_schema);
    let plugin: ValidationPlugin =
        ValidationPlugin::new(ValidationConfig::default().with_route(route));
    let mut valid_req: Request = make_request(Method::Post, "/users");
    valid_req.set_body(
        br#"{"name":"Alice \"A\"\n\t\u0041","email":"alice@example.com","role":"admin","age":30,"score":99.5e0,"active":true,"tags":["a","b"],"meta":{"k":[1,false,null]},"deleted_at":null,"extra":123}"#
            .to_vec(),
    );
    assert_eq!(plugin.validate_request(&valid_req), Ok(true));
    let get_req: Request = make_request(Method::Get, "/users");
    assert_eq!(plugin.validate_request(&get_req), Ok(false));
    let empty_post: Request = make_request(Method::Post, "/users");
    assert_eq!(
        plugin.validate_request(&empty_post).unwrap_err().get_kind(),
        ValidationErrorKind::Body
    );
    let mut oversized: Request = make_request(Method::Post, "/users");
    oversized.set_body(vec![b' '; 5000]);
    assert_eq!(
        plugin.validate_request(&oversized).unwrap_err().get_kind(),
        ValidationErrorKind::Body
    );
    let mut missing_req_prop: Request = make_request(Method::Post, "/users");
    missing_req_prop.set_body(br#"{"name":"Bob"}"#.to_vec());
    let err_req: ValidationFailure = plugin.validate_request(&missing_req_prop).unwrap_err();
    assert_eq!(err_req.get_kind(), ValidationErrorKind::Body);
    assert_eq!(err_req.get_field(), "age");
    assert_eq!(err_req.get_status_code(), DEFAULT_SEMANTIC_STATUS_CODE);
    let mut float_as_int: Request = make_request(Method::Post, "/users");
    float_as_int.set_body(br#"{"name":"Bob","age":12.5}"#.to_vec());
    assert_eq!(
        plugin
            .validate_request(&float_as_int)
            .unwrap_err()
            .get_kind(),
        ValidationErrorKind::Body
    );
    let mut extra_prop: Request = make_request(Method::Post, "/users");
    extra_prop.set_body(br#"{"name":"Bob","age":20,"unknown":1}"#.to_vec());
    assert_eq!(
        plugin
            .validate_request(&extra_prop)
            .unwrap_err()
            .get_field(),
        "unknown"
    );
    let mut short_str: Request = make_request(Method::Post, "/users");
    short_str.set_body(br#"{"name":"A","age":20}"#.to_vec());
    assert!(plugin.validate_request(&short_str).is_err());
    let mut long_str: Request = make_request(Method::Post, "/users");
    long_str.set_body(br#"{"name":"0123456789012345678901234567890123","age":20}"#.to_vec());
    assert!(plugin.validate_request(&long_str).is_err());
    let mut bad_email: Request = make_request(Method::Post, "/users");
    bad_email.set_body(br#"{"name":"Bob","age":20,"email":"nope"}"#.to_vec());
    assert!(plugin.validate_request(&bad_email).is_err());
    let mut bad_role: Request = make_request(Method::Post, "/users");
    bad_role.set_body(br#"{"name":"Bob","age":20,"role":"guest"}"#.to_vec());
    assert!(plugin.validate_request(&bad_role).is_err());
    let mut low_age: Request = make_request(Method::Post, "/users");
    low_age.set_body(br#"{"name":"Bob","age":-1}"#.to_vec());
    assert!(plugin.validate_request(&low_age).is_err());
    let mut high_age: Request = make_request(Method::Post, "/users");
    high_age.set_body(br#"{"name":"Bob","age":200}"#.to_vec());
    assert!(plugin.validate_request(&high_age).is_err());
    let mut empty_tags: Request = make_request(Method::Post, "/users");
    empty_tags.set_body(br#"{"name":"Bob","age":20,"tags":[]}"#.to_vec());
    assert!(plugin.validate_request(&empty_tags).is_err());
    let mut many_tags: Request = make_request(Method::Post, "/users");
    many_tags.set_body(br#"{"name":"Bob","age":20,"tags":[1,2,3,4]}"#.to_vec());
    assert!(plugin.validate_request(&many_tags).is_err());
    let mut wrong_types: Vec<&[u8]> = vec![
        br#"{"name":123,"age":20}"#,
        br#"{"name":"Bob","age":"20"}"#,
        br#"{"name":"Bob","age":20,"score":"hi"}"#,
        br#"{"name":"Bob","age":20,"active":"yes"}"#,
        br#"{"name":"Bob","age":20,"tags":{}}"#,
        br#"{"name":"Bob","age":20,"meta":[]}"#,
        br#"{"name":"Bob","age":20,"deleted_at":false}"#,
        br#"[1,2,3]"#,
    ];
    for payload in wrong_types.drain(..) {
        let mut req: Request = make_request(Method::Post, "/users");
        req.set_body(payload.to_vec());
        assert_eq!(
            plugin.validate_request(&req).unwrap_err().get_kind(),
            ValidationErrorKind::Body
        );
    }
    let arr_schema: JsonBodySchema = JsonBodySchema::array()
        .with_required_body(false)
        .with_min_items(1)
        .with_max_items(2);
    let arr_plugin: ValidationPlugin = ValidationPlugin::new(
        ValidationConfig::default()
            .with_route(RouteSchema::exact("/batch").with_json_body(arr_schema)),
    );
    let empty_arr_req: Request = make_request(Method::Post, "/batch");
    assert_eq!(arr_plugin.validate_request(&empty_arr_req), Ok(true));
    let mut ok_arr: Request = make_request(Method::Post, "/batch");
    ok_arr.set_body(br#"[1, {"a": true}]"#.to_vec());
    assert_eq!(arr_plugin.validate_request(&ok_arr), Ok(true));
    let mut empty_json_arr: Request = make_request(Method::Post, "/batch");
    empty_json_arr.set_body(br#"[]"#.to_vec());
    assert!(arr_plugin.validate_request(&empty_json_arr).is_err());
    let mut big_json_arr: Request = make_request(Method::Post, "/batch");
    big_json_arr.set_body(br#"[1,2,3]"#.to_vec());
    assert!(arr_plugin.validate_request(&big_json_arr).is_err());
    let mut obj_for_arr: Request = make_request(Method::Post, "/batch");
    obj_for_arr.set_body(br#"{"a":1}"#.to_vec());
    assert!(arr_plugin.validate_request(&obj_for_arr).is_err());
}

#[test]
fn test_json_syntax_errors_depth_guard_and_large_schema() {
    let schema: JsonBodySchema = JsonBodySchema::object().with_max_depth(3);
    let plugin: ValidationPlugin = ValidationPlugin::new(
        ValidationConfig::default().with_route(RouteSchema::exact("/s").with_json_body(schema)),
    );
    let malformed: [&[u8]; 22] = [
        b"{",
        b"{1:2}",
        br#"{"a" 1}"#,
        br#"{"a":1,}"#,
        br#"{"a":[1,]}"#,
        br#"{"a":tru}"#,
        br#"{"a":fals}"#,
        br#"{"a":nul}"#,
        br#"{"a":01}"#,
        br#"{"a":1.}"#,
        br#"{"a":1e}"#,
        br#"{"a":1e+}"#,
        br#"{"a":-}"#,
        br#"{"a":"unterminated"#,
        br#"{"a":"\x"}"#,
        br#"{"a":"\u123"}"#,
        br#"{"a":"\u123g"}"#,
        b"{\"a\":\"\x01\"}",
        br#"{"a":1} trailing"#,
        br#"{"a":{"b":{"c":{"d":1}}}}"#,
        br#"{"a":[[[1]]]}"#,
        &[b'{', b'"', 0xFF, b'"', b':', b'1', b'}'],
    ];
    for bad in malformed {
        let mut req: Request = make_request(Method::Post, "/s");
        req.set_body(bad.to_vec());
        let err: ValidationFailure = plugin.validate_request(&req).unwrap_err();
        assert_eq!(err.get_kind(), ValidationErrorKind::JsonSyntax);
        assert_eq!(err.get_status_code(), HttpStatus::BadRequest.code());
    }
    let mut valid_escapes: Request = make_request(Method::Post, "/s");
    valid_escapes
        .set_body(br#"{"k\/b\b\f\r\u00e9":"v\\\/\"","n":-0.5e-2,"n2":1e+2,"b":false}"#.to_vec());
    assert_eq!(plugin.validate_request(&valid_escapes), Ok(true));
    let mut large_schema: JsonBodySchema = JsonBodySchema::object();
    for i in 0..70usize {
        large_schema = large_schema.with_property(
            JsonPropertyRule::new(format!("p{i}"), JsonValueType::Integer).with_required(i == 68),
        );
    }
    let large_plugin: ValidationPlugin = ValidationPlugin::new(
        ValidationConfig::default()
            .with_route(RouteSchema::exact("/large").with_json_body(large_schema)),
    );
    let mut missing_68: Request = make_request(Method::Post, "/large");
    missing_68.set_body(br#"{"p0":1}"#.to_vec());
    assert_eq!(
        large_plugin
            .validate_request(&missing_68)
            .unwrap_err()
            .get_field(),
        "p68"
    );
    let mut has_68: Request = make_request(Method::Post, "/large");
    has_68.set_body(br#"{"p68":7}"#.to_vec());
    assert_eq!(large_plugin.validate_request(&has_68), Ok(true));
}

#[test]
fn test_route_matching_prefix_bypass_methods_and_stats() {
    let config: ValidationConfig = ValidationConfig::default()
        .with_bypass_path("/healthz")
        .with_semantic_status_code(422)
        .with_problem_type_uri("https://example.com/probs/validation")
        .with_route(
            RouteSchema::prefix("/api").with_header(ParamRule::new("x-api").with_required(true)),
        )
        .with_route(
            RouteSchema::prefix("/api/v1").with_header(ParamRule::new("x-v1").with_required(true)),
        )
        .with_route(
            RouteSchema::exact("/api/v1/exact")
                .with_header(ParamRule::new("x-exact").with_required(true)),
        )
        .with_route(
            RouteSchema::exact("/custom")
                .with_methods(vec![Method::Unknown("PURGE".to_owned())])
                .with_header(ParamRule::new("x-purge").with_required(true)),
        );
    let plugin: Arc<ValidationPlugin> = Arc::new(ValidationPlugin::new(config));
    let health_req: Request = make_request(Method::Get, "/healthz");
    assert_eq!(plugin.validate_request(&health_req), Ok(false));
    let unmatched: Request = make_request(Method::Get, "/other");
    assert_eq!(plugin.validate_request(&unmatched), Ok(false));
    let mut exact_req: Request = make_request(Method::Get, "/api/v1/exact");
    add_header(&mut exact_req, "x-exact", "1");
    assert_eq!(plugin.validate_request(&exact_req), Ok(true));
    let mut v1_req: Request = make_request(Method::Get, "/api/v1/items");
    add_header(&mut v1_req, "x-v1", "1");
    assert_eq!(plugin.validate_request(&v1_req), Ok(true));
    let mut v10_req: Request = make_request(Method::Get, "/api/v10/items");
    add_header(&mut v10_req, "x-api", "1");
    assert_eq!(plugin.validate_request(&v10_req), Ok(true));
    let mut custom_req: Request = make_request(Method::Unknown("PURGE".to_owned()), "/custom");
    assert!(plugin.validate_request(&custom_req).is_err());
    add_header(&mut custom_req, "x-purge", "yes");
    assert_eq!(plugin.validate_request(&custom_req), Ok(true));
    let mut handles: Vec<thread::JoinHandle<()>> = Vec::new();
    for _ in 0..4usize {
        let p: Arc<ValidationPlugin> = Arc::clone(&plugin);
        let r: Request = exact_req.clone();
        handles.push(thread::spawn(move || {
            for _ in 0..5usize {
                assert_eq!(p.validate_request(&r), Ok(true));
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    let snap: ValidationStatsSnapshot = plugin.stats();
    assert_eq!(snap.get_validated_ok(), 24);
    assert_eq!(snap.get_rejected_header(), 1);
    assert_eq!(snap.get_bypassed(), 2);
}

struct OkRoute;

impl ServerHook for OkRoute {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        ctx.get_mut_response()
            .set_status_code(HttpStatus::Ok.code())
            .set_body(b"passed");
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        Status::Continue
    }
}

#[tokio::test]
async fn test_end_to_end_hook_rfc9457_and_head_wire() {
    let mut uninit_ctx: Context = Context::default();
    let listener_dummy: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dummy_addr: SocketAddr = listener_dummy.local_addr().unwrap();
    let (client_res, accept_res): (
        Result<TcpStream, io::Error>,
        Result<(TcpStream, SocketAddr), io::Error>,
    ) = tokio::join!(TcpStream::connect(dummy_addr), listener_dummy.accept());
    let _client_keep: TcpStream = client_res.unwrap();
    let (srv_sock, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    let mut dummy_stream: Stream = Stream::new(srv_sock, Default::default(), false);
    if ValidationPlugin::get().is_none() {
        assert_eq!(
            ValidationHook::try_handle_sync(&mut dummy_stream, &mut uninit_ctx),
            Some(Status::Continue)
        );
        let hook_uninit: ValidationHook =
            ValidationHook::new(&mut dummy_stream, &mut uninit_ctx).await;
        assert_eq!(
            hook_uninit.handle(&mut dummy_stream, &mut uninit_ctx).await,
            Status::Continue
        );
    }
    let config: ValidationConfig = ValidationConfig::default()
        .with_problem_type_uri("https://api.test/errors/\"quote\"\n\r\t\x08\x0c\x01")
        .with_route(
            RouteSchema::exact("/orders")
                .with_header(ParamRule::new("x-token").with_required(true))
                .with_json_body(
                    JsonBodySchema::object()
                        .with_required_body(true)
                        .with_property(
                            JsonPropertyRule::new("qty", JsonValueType::Integer)
                                .with_required(true)
                                .with_num_range(1.0, 10.0),
                        ),
                ),
        );
    let _: &'static ValidationPlugin = ValidationPlugin::init(config);
    let probe: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = probe.local_addr().unwrap();
    drop(probe);
    let mut server_cfg: ServerConfig = ServerConfig::default();
    server_cfg.set_address(addr.to_string());
    let mut server: Server = Server::default();
    server
        .server_config(server_cfg)
        .request_middleware::<ValidationHook>()
        .route::<OkRoute>("/orders");
    let control: ServerControlHook = server.run().await.unwrap();
    let mut conn: TcpStream = TcpStream::connect(addr).await.unwrap();
    let bad_hdr_wire: &[u8] =
        b"POST /orders HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9\r\nConnection: close\r\n\r\n{\"qty\":2}";
    conn.write_all(bad_hdr_wire).await.unwrap();
    let mut resp_bytes: Vec<u8> = Vec::new();
    let _: usize = conn.read_to_end(&mut resp_bytes).await.unwrap();
    let resp_str: &str = from_utf8(&resp_bytes).unwrap();
    assert!(resp_str.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    assert!(resp_str.contains(PROBLEM_JSON_CONTENT_TYPE));
    assert!(resp_str.contains("\"status\":400"));
    assert!(resp_str.contains("\"field\":\"x-token\""));
    let mut conn2: TcpStream = TcpStream::connect(addr).await.unwrap();
    let bad_schema_wire: &[u8] = b"POST /orders HTTP/1.1\r\nHost: localhost\r\nx-token: ok\r\nContent-Length: 10\r\nConnection: close\r\n\r\n{\"qty\":99}";
    conn2.write_all(bad_schema_wire).await.unwrap();
    let mut resp2: Vec<u8> = Vec::new();
    let _: usize = conn2.read_to_end(&mut resp2).await.unwrap();
    let resp2_str: &str = from_utf8(&resp2).unwrap();
    assert!(resp2_str.starts_with("HTTP/1.1 422 Unprocessable Entity\r\n"));
    assert!(resp2_str.contains("\"status\":422"));
    assert!(resp2_str.contains("\"field\":\"qty\""));
    let mut conn3: TcpStream = TcpStream::connect(addr).await.unwrap();
    let ok_wire: &[u8] = b"POST /orders HTTP/1.1\r\nHost: localhost\r\nx-token: ok\r\nContent-Length: 9\r\nConnection: close\r\n\r\n{\"qty\":5}";
    conn3.write_all(ok_wire).await.unwrap();
    let mut resp3: Vec<u8> = Vec::new();
    let _: usize = conn3.read_to_end(&mut resp3).await.unwrap();
    let resp3_str: &str = from_utf8(&resp3).unwrap();
    assert!(resp3_str.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(resp3_str.ends_with("passed"));
    let mut conn4: TcpStream = TcpStream::connect(addr).await.unwrap();
    let head_wire: &[u8] = b"HEAD /orders HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    conn4.write_all(head_wire).await.unwrap();
    let mut resp4: Vec<u8> = Vec::new();
    let _: usize = conn4.read_to_end(&mut resp4).await.unwrap();
    let resp4_str: &str = from_utf8(&resp4).unwrap();
    assert!(resp4_str.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    let head_end: usize = resp4_str.find("\r\n\r\n").unwrap();
    assert_eq!(head_end + 4, resp4_str.len());
    let mut direct_ok_ctx: Context = Context::default();
    direct_ok_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/unmatched".to_owned());
    let direct_hook_ok: ValidationHook =
        ValidationHook::new(&mut dummy_stream, &mut direct_ok_ctx).await;
    assert_eq!(
        direct_hook_ok
            .handle(&mut dummy_stream, &mut direct_ok_ctx)
            .await,
        Status::Continue
    );
    let mut direct_err_ctx: Context = Context::default();
    direct_err_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/orders".to_owned());
    let direct_hook_err: ValidationHook =
        ValidationHook::new(&mut dummy_stream, &mut direct_err_ctx).await;
    assert_eq!(
        direct_hook_err
            .handle(&mut dummy_stream, &mut direct_err_ctx)
            .await,
        Status::Reject
    );
    control.shutdown().await;
    control.wait().await;
}

#[test]
fn test_validation_edge_branches_full_coverage() {
    assert_eq!(format!("{}", ValidationErrorKind::Header), KIND_HEADER);
    assert_eq!(format!("{}", ValidationErrorKind::Query), KIND_QUERY);
    assert_eq!(format!("{}", ValidationErrorKind::Body), KIND_BODY);
    assert_eq!(
        format!("{}", ValidationErrorKind::JsonSyntax),
        KIND_JSON_SYNTAX
    );
    let default_body: JsonBodySchema = JsonBodySchema::default();
    assert_eq!(default_body.get_root_type(), JsonValueType::Object);
    assert_eq!(normalize_route_path(""), "/");
    assert_eq!(normalize_route_path("/"), "/");
    assert_eq!(normalize_route_path("rel/path/"), "/rel/path");
    assert!(prefix_matches("/anything", "/"));
    assert!(prefix_matches("/api", "/api"));
    assert!(!prefix_matches("relative", "/"));
    assert!(!matches_string_format(StringFormat::Email, "a@-b.com"));
    assert!(!matches_string_format(StringFormat::Email, "a@b!.com"));
    assert!(!matches_string_format(StringFormat::Email, "a@b.c-"));
    assert!(!matches_string_format(StringFormat::Email, "a@b.c."));
    assert!(matches_string_format(StringFormat::IsoDate, "2024-02-29"));
    assert!(matches_string_format(StringFormat::IsoDate, "2000-02-29"));
    assert!(!matches_string_format(StringFormat::IsoDate, "1900-02-29"));
    assert!(!matches_string_format(StringFormat::IsoDate, "2023-02-29"));
    assert!(!matches_string_format(StringFormat::IsoDate, "2026-01/01"));
    assert!(matches_string_format(StringFormat::IsoDate, "2026-04-30"));
    assert!(!matches_string_format(StringFormat::IsoDate, "2026-13-01"));
    let mut p_int_min: ParamRule = ParamRule::new("a");
    p_int_min.set_int_min(Some(1));
    assert!(validate_param_value(&p_int_min, ValidationErrorKind::Query, "2").is_ok());
    let mut p_int_max: ParamRule = ParamRule::new("b");
    p_int_max.set_int_max(Some(5));
    assert!(validate_param_value(&p_int_max, ValidationErrorKind::Query, "2").is_ok());
    let mut p_flt_min: ParamRule = ParamRule::new("c");
    p_flt_min.set_float_min(Some(1.0));
    assert!(validate_param_value(&p_flt_min, ValidationErrorKind::Query, "2.0").is_ok());
    let mut p_flt_max: ParamRule = ParamRule::new("d");
    p_flt_max.set_float_max(Some(5.0));
    assert!(validate_param_value(&p_flt_max, ValidationErrorKind::Query, "2.0").is_ok());
    let mut esc_buf: Vec<u8> = Vec::new();
    push_json_escaped_str(&mut esc_buf, "a\\b\"");
    assert_eq!(esc_buf, br#""a\\b\"""#);
    let custom_fail: ValidationFailure = make_failure(
        ValidationErrorKind::Body,
        "f",
        "m",
        HttpStatus::Conflict.code(),
    );
    let custom_json: Vec<u8> = build_problem_json("https://t", &custom_fail);
    assert!(
        from_utf8(&custom_json)
            .unwrap()
            .contains(TITLE_VALIDATION_FAILED)
    );
    let all_methods_cfg: ValidationConfig = ValidationConfig::default()
        .with_route(
            RouteSchema::exact("/all-methods")
                .with_methods(vec![
                    Method::Get,
                    Method::Post,
                    Method::Put,
                    Method::Delete,
                    Method::Patch,
                    Method::Head,
                    Method::Options,
                    Method::Connect,
                    Method::Trace,
                    Method::Unknown("PURGE".to_owned()),
                ])
                .with_header(ParamRule::new("x-opt").with_required(false))
                .with_query(ParamRule::new("q-req").with_required(true)),
        )
        .with_route(RouteSchema::prefix("/"));
    let plugin_all: ValidationPlugin = ValidationPlugin::new(all_methods_cfg);
    let mut req_missing_q: Request = Request::default();
    req_missing_q
        .set_method(Method::Delete)
        .set_path("/all-methods".to_owned());
    let err_q: ValidationFailure = plugin_all.validate_request(&req_missing_q).unwrap_err();
    assert_eq!(err_q.get_kind(), ValidationErrorKind::Query);
    let mut req_ok_all: Request = Request::default();
    req_ok_all
        .set_method(Method::Unknown("PURGE".to_owned()))
        .set_path("/all-methods".to_owned());
    req_ok_all
        .get_mut_querys()
        .insert("q-req".to_owned(), VecDeque::from(vec!["1".to_owned()]));
    assert_eq!(plugin_all.validate_request(&req_ok_all), Ok(true));
    let mut prop_min_only: JsonPropertyRule = JsonPropertyRule::new("nmin", JsonValueType::Number);
    prop_min_only.set_min_num(Some(1.0));
    let mut prop_max_only: JsonPropertyRule = JsonPropertyRule::new("nmax", JsonValueType::Number);
    prop_max_only.set_max_num(Some(10.0));
    let edge_schema: JsonBodySchema = JsonBodySchema::object()
        .with_property(JsonPropertyRule::new("name", JsonValueType::String))
        .with_property(JsonPropertyRule::new("flag", JsonValueType::Boolean))
        .with_property(JsonPropertyRule::new("arr", JsonValueType::Array))
        .with_property(JsonPropertyRule::new("obj", JsonValueType::Object))
        .with_property(prop_min_only)
        .with_property(prop_max_only);
    let compiled_obj: CompiledJsonBodySchema = CompiledJsonBodySchema::compile(edge_schema);
    assert!(compiled_obj.validate_body(b"{}", 422).is_ok());
    assert!(
        compiled_obj
            .validate_body(
                b" \t\r\n{\"na\\u006de\":\"a\\nb\\tc\",\"flag\":false,\"arr\":[1,2],\"obj\":{\"a\":1,\"b\":2},\"nmin\":2,\"nmax\":3}\r\n ",
                422
            )
            .is_ok()
    );
    assert!(compiled_obj.validate_body(b"{\"obj\":{}}", 422).is_ok());
    for bad_json in [
        &b"   "[..],
        &b"{\"name\":\"\\u12\"}"[..],
        &b"{\"name\":\"\\u12"[..],
        &b"{\"name\":\"a\\n"[..],
        &b"{\"name\":\"a\\n\x01\"}"[..],
        &b"{\"name\":\"a\\"[..],
        &b"{\"name\":\"a\\nb"[..],
        &b"{\"name\":\"a\\nb\x01\"}"[..],
        &b"{\"nmin\":-"[..],
        &b"{\"nmin\":1e309}"[..],
        &b"{\"name\":"[..],
        &b"{\"extra\":"[..],
        &b"{\"arr\":[1 2]}"[..],
        &b"{\"obj\":{\"k\" 1}}"[..],
        &b"{\"obj\":{\"a\":1 \"b\":2}}"[..],
        &b"{\"name\" 1}"[..],
        &b"{\"name\":\"ok\" 1}"[..],
    ] {
        assert!(compiled_obj.validate_body(bad_json, 422).is_err());
    }
    let compiled_arr_unbounded: CompiledJsonBodySchema =
        CompiledJsonBodySchema::compile(JsonBodySchema::array());
    assert!(compiled_arr_unbounded.validate_body(b"[1,2]", 422).is_ok());
    let mut any_root: JsonBodySchema = JsonBodySchema::object();
    any_root.set_root_type(JsonValueType::Any);
    let compiled_any: CompiledJsonBodySchema = CompiledJsonBodySchema::compile(any_root);
    assert!(compiled_any.validate_body(b"123", 422).is_ok());
    let mut opt_overflow_schema: JsonBodySchema = JsonBodySchema::object();
    for idx in 0..66usize {
        let rule: JsonPropertyRule =
            JsonPropertyRule::new(format!("p{idx}"), JsonValueType::Integer)
                .with_required(idx == 64);
        opt_overflow_schema = opt_overflow_schema.with_property(rule);
    }
    let compiled_ov: CompiledJsonBodySchema = CompiledJsonBodySchema::compile(opt_overflow_schema);
    assert!(
        compiled_ov
            .validate_body(b"{\"p64\":1,\"p65\":2}", 422)
            .is_ok()
    );
}

#[test]
fn simd_uuid_alphanum_and_json_escape_full_branch_coverage() {
    for bad_uuid in [
        "550e8400xe29b-41d4-a716-446655440000",
        "550e8400-e29bx41d4-a716-446655440000",
        "550e8400-e29b-41d4xa716-446655440000",
        "550e8400-e29b-41d4-a716x446655440000",
        "550e840g-e29b-41d4-a716-446655440000",
        "550e8400-e29b-41d4-a71g-446655440000",
        "550e-400-e29b-41d4-a716-446655440000",
        "550e8400-e29b-41-4-a716-446655440000",
        "550e8400-e29b-41d4-a716-44665544g000",
        "550e8400-e29b-41d4-a716-446655440g00",
        "550e8400-e29b-41d4-a716-4466554400g0",
        "550e8400-e29b-41d4-a716-44665544000g",
    ] {
        assert!(!is_valid_uuid(bad_uuid.as_bytes()));
    }
    assert!(is_valid_alphanum(b"Abcdef0123456789XYZ"));
    assert!(!is_valid_alphanum(b"Abcdef012345678-XYZ"));
    assert!(!is_valid_alphanum(b"Abcdef0123456789XY-"));
    let mut json_buf: Vec<u8> = Vec::new();
    push_json_escaped_str(&mut json_buf, "0123456789abcdef");
    assert_eq!(json_buf, b"\"0123456789abcdef\"");
    json_buf.clear();
    push_json_escaped_str(&mut json_buf, "abcdefghijklmnopqrstuvwxyz0123456789");
    assert_eq!(json_buf, b"\"abcdefghijklmnopqrstuvwxyz0123456789\"");
    json_buf.clear();
    push_json_escaped_str(&mut json_buf, "0123456789abcdef\"tail\\end");
    assert_eq!(json_buf, b"\"0123456789abcdef\\\"tail\\\\end\"");
    let mut s_ctx: Context = Context::default();
    let fail1: ValidationFailure = make_failure(ValidationErrorKind::Query, "q", "bad", 400);
    let fail2: ValidationFailure = make_failure(ValidationErrorKind::Body, "b", "custom", 418);
    stash_validation_failure(&mut s_ctx, fail1.clone());
    stash_validation_failure(&mut s_ctx, fail2.clone());
    assert_eq!(take_validation_failure(&mut s_ctx), Some(fail2.clone()));
    assert_eq!(take_validation_failure(&mut s_ctx), None);
    let shared_slot: Arc<dyn Any + Send + Sync> =
        Arc::clone(s_ctx.get_attributes().get(ATTR_VALIDATION_FAILURE).unwrap());
    assert_eq!(take_validation_failure(&mut s_ctx), None);
    stash_validation_failure(&mut s_ctx, fail1.clone());
    drop(shared_slot);
    s_ctx
        .get_mut_attributes()
        .insert(ATTR_VALIDATION_FAILURE.to_owned(), Arc::new(77usize));
    assert_eq!(take_validation_failure(&mut s_ctx), None);
    stash_validation_failure(&mut s_ctx, fail2.clone());
    assert_eq!(take_validation_failure(&mut s_ctx), Some(fail2));
}

#[tokio::test]
async fn test_validation_wave7_problem_wire_custom_status_and_fallbacks() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let mut client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    let mut stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    let plugin: ValidationPlugin = ValidationPlugin::new(ValidationConfig::default());
    let custom_fail: ValidationFailure =
        make_failure(ValidationErrorKind::Body, "x", "teapot", 418);
    let mut ctx_h1: Context = Context::default();
    ctx_h1
        .get_mut_request()
        .set_method(Method::Post)
        .set_version(HttpVersion::Http1_1);
    plugin
        .send_problem_response(&mut stream, &mut ctx_h1, &custom_fail)
        .await;
    let mut buf: [u8; 512] = [0u8; 512];
    let n1: usize = client.read(&mut buf).await.unwrap();
    assert!(from_utf8(&buf[..n1]).unwrap().starts_with("HTTP/1.1 418 "));
    let mut ctx_h2: Context = Context::default();
    ctx_h2
        .get_mut_request()
        .set_method(Method::Post)
        .set_version(HttpVersion::Http2);
    plugin
        .send_problem_response(&mut stream, &mut ctx_h2, &custom_fail)
        .await;
    let mut ctx_hdr: Context = Context::default();
    ctx_hdr
        .get_mut_request()
        .set_method(Method::Post)
        .set_version(HttpVersion::Http1_1);
    ctx_hdr.get_mut_response().set_header("x-pre", "1");
    plugin
        .send_problem_response(&mut stream, &mut ctx_hdr, &custom_fail)
        .await;
}

#[test]
fn test_wave14_branch_coverage() {
    assert!(!is_valid_email(b"0123456789abcdef0123456789abcdef"));
    assert!(is_valid_email(b"0123456789abcdef@example.com"));
    let mut large_req: Request = Request::default();
    for i in 0..20usize {
        large_req
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from(["1".to_owned()]));
        large_req
            .get_mut_querys()
            .insert(format!("q-{i}"), VecDeque::from(["1".to_owned()]));
    }
    assert_eq!(
        find_req_header_front(large_req.get_headers(), "x-h-5"),
        Some("1")
    );
    assert_eq!(
        find_req_query_front(large_req.get_querys(), "q-5"),
        Some("1")
    );
    let mut cfg: ValidationConfig = ValidationConfig::default();
    for i in 0..10usize {
        cfg = cfg
            .with_route(RouteSchema::exact(format!("/route-{i}")).with_methods(vec![Method::Get]));
    }
    let plugin: ValidationPlugin = ValidationPlugin::new(cfg);
    let mut r_hit: Request = Request::default();
    r_hit
        .set_method(Method::Get)
        .set_path("/route-5".to_owned());
    assert_eq!(plugin.validate_request(&r_hit), Ok(true));
    let mut r_method_miss: Request = Request::default();
    r_method_miss
        .set_method(Method::Post)
        .set_path("/route-5".to_owned());
    assert_eq!(plugin.validate_request(&r_method_miss), Ok(false));
    let mut r_path_miss: Request = Request::default();
    r_path_miss
        .set_method(Method::Get)
        .set_path("/unknown".to_owned());
    assert_eq!(plugin.validate_request(&r_path_miss), Ok(false));

    assert!(prefix_matches("/any/path", "/"));
    assert!(!prefix_matches("no-leading-slash", "/"));
    assert!(!prefix_matches("/other/path", "/api"));
    let mut bad_utf8_json: Vec<u8> = b"{\"num\":\"".to_vec();
    bad_utf8_json.push(0xFF);
    bad_utf8_json.extend_from_slice(b"\\n\"}");
    let utf8_schema: CompiledJsonBodySchema = CompiledJsonBodySchema::compile(
        JsonBodySchema::object().with_property(JsonPropertyRule::new("num", JsonValueType::String)),
    );
    assert!(utf8_schema.validate_body(&bad_utf8_json, 422).is_err());
    assert_eq!(parse_json_i64_fast(""), None);
    assert_eq!(parse_json_i64_fast("1234567890123456789"), None);
    assert_eq!(parse_json_i64_fast("-42"), Some(-42));
    assert_eq!(parse_json_i64_fast("42"), Some(42));

    let mut small_attrs: HashMap<String, ArcAnySendSync> = HashMap::new();
    let _: Option<ArcAnySendSync> = small_attrs.insert("ak-0".to_owned(), Arc::new(0usize));
    assert!(find_attr_slot_mut(&mut small_attrs, "ak-0").is_some());
    assert!(find_attr_slot_mut(&mut small_attrs, "ak-9").is_none());
    assert!(find_attr_slot_mut(&mut small_attrs, "short").is_none());

    let mut large_attrs: HashMap<String, ArcAnySendSync> = HashMap::new();
    for i in 0..20usize {
        let _: Option<ArcAnySendSync> = large_attrs.insert(format!("ak-{i}"), Arc::new(i));
    }
    assert!(find_attr_slot_mut(&mut large_attrs, "ak-4").is_some());
    assert!(find_attr_slot_mut(&mut large_attrs, "ak-missing").is_none());

    let mut num_rule: JsonPropertyRule = JsonPropertyRule::new("num", JsonValueType::Integer);
    let _: &mut JsonPropertyRule = num_rule.set_min_num(Some(0.0));
    let small_schema: JsonBodySchema = JsonBodySchema::object()
        .with_property(JsonPropertyRule::new("", JsonValueType::String))
        .with_property(num_rule);
    let compiled_small: CompiledJsonBodySchema = CompiledJsonBodySchema::compile(small_schema);
    assert!(
        compiled_small
            .validate_body(br#"{"": "ok", "nxx": 1, "num": 12345678901234567890}"#, 422)
            .is_ok()
    );

    let mut big_schema: JsonBodySchema =
        JsonBodySchema::object().with_property(JsonPropertyRule::new("", JsonValueType::String));
    for i in 0..20usize {
        big_schema = big_schema.with_property(JsonPropertyRule::new(
            format!("p_{i}"),
            JsonValueType::Integer,
        ));
    }
    let compiled_big: CompiledJsonBodySchema = CompiledJsonBodySchema::compile(big_schema);
    assert!(
        compiled_big
            .validate_body(br#"{"": "ok", "p_5": 12, "z_unknown": 1}"#, 422)
            .is_ok()
    );

    let mut many_cfg: ValidationConfig = ValidationConfig::default()
        .with_bypass_path("/")
        .with_route(RouteSchema::exact("/").with_methods(vec![Method::Post]))
        .with_route(RouteSchema::prefix("/").with_methods(vec![Method::Put]));
    for i in 0..12usize {
        many_cfg = many_cfg.with_bypass_path(format!("/bp/{i}"));
    }
    for i in 0..20usize {
        many_cfg = many_cfg
            .with_route(RouteSchema::exact(format!("/ex/{i}")).with_methods(vec![Method::Get]));
    }
    let many_plugin: ValidationPlugin = ValidationPlugin::new(many_cfg);
    let mut r_bp_hit: Request = Request::default();
    r_bp_hit
        .set_method(Method::Get)
        .set_path("/bp/5".to_owned());
    assert_eq!(many_plugin.validate_request(&r_bp_hit), Ok(false));
    let mut r_bp_miss: Request = Request::default();
    r_bp_miss
        .set_method(Method::Get)
        .set_path("/bp/99".to_owned());
    assert_eq!(many_plugin.validate_request(&r_bp_miss), Ok(false));
    let mut r_ex_hit: Request = Request::default();
    r_ex_hit
        .set_method(Method::Get)
        .set_path("/ex/5".to_owned());
    assert_eq!(many_plugin.validate_request(&r_ex_hit), Ok(true));
    let mut r_ex_mm: Request = Request::default();
    r_ex_mm
        .set_method(Method::Post)
        .set_path("/ex/5".to_owned());
    assert_eq!(many_plugin.validate_request(&r_ex_mm), Ok(false));
    let mut r_ex_root: Request = Request::default();
    r_ex_root.set_method(Method::Post).set_path("/".to_owned());
    assert_eq!(many_plugin.validate_request(&r_ex_root), Ok(false));
    let mut r_pref_root: Request = Request::default();
    r_pref_root
        .set_method(Method::Put)
        .set_path("/anything".to_owned());
    assert_eq!(many_plugin.validate_request(&r_pref_root), Ok(true));

    let no_root_bp: ValidationConfig = ValidationConfig::default()
        .with_bypass_path("/health")
        .with_bypass_path("/healthz-long")
        .with_route(RouteSchema::exact("/a/b").with_methods(vec![Method::Get]))
        .with_route(RouteSchema::prefix("/api").with_methods(vec![Method::Get]))
        .with_route(RouteSchema::prefix("/app").with_methods(vec![Method::Get]))
        .with_route(RouteSchema::prefix("/api/v2").with_methods(vec![Method::Get]));
    let nr_plugin: ValidationPlugin = ValidationPlugin::new(no_root_bp);
    let mut r_short: Request = Request::default();
    r_short.set_method(Method::Get).set_path("/".to_owned());
    assert_eq!(nr_plugin.validate_request(&r_short), Ok(false));
    let mut r_miss_b1: Request = Request::default();
    r_miss_b1
        .set_method(Method::Get)
        .set_path("/zzzzzz".to_owned());
    assert_eq!(nr_plugin.validate_request(&r_miss_b1), Ok(false));
    let mut r_bp_sm_hit: Request = Request::default();
    r_bp_sm_hit
        .set_method(Method::Get)
        .set_path("/health".to_owned());
    assert_eq!(nr_plugin.validate_request(&r_bp_sm_hit), Ok(false));
    let mut r_bp_sm_miss: Request = Request::default();
    r_bp_sm_miss
        .set_method(Method::Get)
        .set_path("/h_miss".to_owned());
    assert_eq!(nr_plugin.validate_request(&r_bp_sm_miss), Ok(false));
    let mut r_bp_sm_len: Request = Request::default();
    r_bp_sm_len
        .set_method(Method::Get)
        .set_path("/h_short".to_owned());
    assert_eq!(nr_plugin.validate_request(&r_bp_sm_len), Ok(false));
    let utf8_schema: ValidationPlugin = ValidationPlugin::new(
        ValidationConfig::default().with_route(
            RouteSchema::exact("/utf8")
                .with_methods(vec![Method::Post])
                .with_json_body(
                    JsonBodySchema::object()
                        .with_property(JsonPropertyRule::new("note", JsonValueType::String)),
                ),
        ),
    );
    let mut r_utf8_ok: Request = Request::default();
    r_utf8_ok
        .set_method(Method::Post)
        .set_path("/utf8".to_owned())
        .set_body(r#"{"note":"line1\ncafé_0123456789abcdef_world"}"#.as_bytes().to_vec());
    assert_eq!(utf8_schema.validate_request(&r_utf8_ok), Ok(true));
    let mut r_utf8_bad: Request = Request::default();
    r_utf8_bad
        .set_method(Method::Post)
        .set_path("/utf8".to_owned())
        .set_body(b"{\"note\":\"line1\\n\xff\xfe\"}".to_vec());
    assert!(utf8_schema.validate_request(&r_utf8_bad).is_err());
}
