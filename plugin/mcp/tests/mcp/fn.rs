use super::*;

struct FailingSerialize;

impl Serialize for FailingSerialize {
    fn serialize<S>(&self, _: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        Err(ser::Error::custom("serialize failed"))
    }
}

fn set_req_header(req: &mut Request, key: &str, val: &str) {
    let mut dq: VecDeque<String> = VecDeque::new();
    dq.push_back(val.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), dq);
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
async fn test_mcp_initialize_tools_resources_prompts_sessions_and_origin_guard() {
    let mut registry: McpRegistry = McpRegistry::new();
    registry.register_tool(
        McpTool {
            name: "sum".to_owned(),
            description: "Adds two integers".to_owned(),
            input_schema: json!({"type":"object"}),
        },
        |args: Value| async move {
            let a: i64 = args.get("a").and_then(Value::as_i64).unwrap_or(0);
            let b: i64 = args.get("b").and_then(Value::as_i64).unwrap_or(0);
            Ok(McpToolResult::text(format!("{}", a + b)))
        },
    );
    registry.register_resource(
        McpResource {
            uri: "hyperlane://status".to_owned(),
            name: "status".to_owned(),
            description: "Server status".to_owned(),
            mime_type: "application/json".to_owned(),
        },
        |uri: String| async move {
            Ok(McpResourceContent {
                uri,
                mime_type: "application/json".to_owned(),
                text: "{\"healthy\":true}".to_owned(),
            })
        },
    );
    registry.register_prompt(
        McpPrompt {
            name: "greet".to_owned(),
            description: "Greeting prompt".to_owned(),
            arguments: vec![McpPromptArgument {
                name: "user".to_owned(),
                description: "Username".to_owned(),
                required: true,
            }],
        },
        |args: Value| async move {
            let user: &str = args.get("user").and_then(Value::as_str).unwrap_or("guest");
            Ok(json!({
                "messages": [{"role": "user", "content": {"type": "text", "text": format!("Hello {user}")}}]
            }))
        },
    );
    let mut cfg: McpServerConfig = McpServerConfig::default();
    cfg.set_max_sessions(1)
        .set_allowed_origins(vec!["https://trusted.example".to_owned()]);
    assert!(is_origin_allowed(
        Some("https://trusted.example"),
        cfg.get_allowed_origins()
    ));
    assert!(!is_origin_allowed(
        Some("https://evil.example"),
        cfg.get_allowed_origins()
    ));
    let init_req: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let init_out: McpDispatchOutcome = registry.handle_json_bytes(init_req, None, &cfg).await;
    let session_id: String = match init_out {
        McpDispatchOutcome::Response {
            body,
            new_session_id: Some(sid),
        } => {
            let v: Value = from_slice(&body).unwrap();
            assert_eq!(v["result"]["protocolVersion"], DEFAULT_MCP_PROTOCOL_VERSION);
            sid
        }
        other => panic!("unexpected outcome: {other:?}"),
    };
    assert_eq!(registry.session_count(), 1usize);
    assert_eq!(
        registry.handle_json_bytes(init_req, None, &cfg).await,
        McpDispatchOutcome::SessionLimitReached
    );
    let bad_sid_out: McpDispatchOutcome = registry
        .handle_json_bytes(
            br#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
            Some("unknown-session"),
            &cfg,
        )
        .await;
    assert_eq!(bad_sid_out, McpDispatchOutcome::UnknownSession);
    let call_req: &[u8] =
        br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sum","arguments":{"a":9,"b":11}}}"#;
    let call_out: McpDispatchOutcome = registry
        .handle_json_bytes(call_req, Some(&session_id), &cfg)
        .await;
    let McpDispatchOutcome::Response {
        body: call_body, ..
    } = call_out
    else {
        panic!("expected tool response");
    };
    let call_json: Value = from_slice(&call_body).unwrap();
    assert_eq!(call_json["result"]["content"][0]["text"], "20");
    let read_req: Vec<u8> = to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "resources/read",
        "params": {
            "uri": "hyperlane://status"
        }
    }))
    .unwrap();
    let McpDispatchOutcome::Response {
        body: read_body, ..
    } = registry
        .handle_json_bytes(&read_req, Some(&session_id), &cfg)
        .await
    else {
        panic!("expected resource response");
    };
    let read_json: Value = from_slice(&read_body).unwrap();
    assert_eq!(
        read_json["result"]["contents"][0]["text"],
        "{\"healthy\":true}"
    );
    let prompt_req: &[u8] =
        br#"{"jsonrpc":"2.0","id":5,"method":"prompts/get","params":{"name":"greet","arguments":{"user":"ada"}}}"#;
    let McpDispatchOutcome::Response {
        body: prompt_body, ..
    } = registry
        .handle_json_bytes(prompt_req, Some(&session_id), &cfg)
        .await
    else {
        panic!("expected prompt response");
    };
    let prompt_json: Value = from_slice(&prompt_body).unwrap();
    assert_eq!(
        prompt_json["result"]["messages"][0]["content"]["text"],
        "Hello ada"
    );
    assert!(registry.close_session(&session_id));
    assert_eq!(registry.session_count(), 0usize);
}

#[tokio::test]
async fn test_mcp_non_string_params_preserve_id_and_invalid_params_code() {
    let registry: McpRegistry = McpRegistry::new();
    let cfg: McpServerConfig = McpServerConfig::default();
    let cases: [(&[u8], Value); 4] = [
        (
            br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":123}}"#,
            json!(7),
        ),
        (
            br#"{"jsonrpc":"2.0","id":8,"method":"resources/read","params":{"uri":123}}"#,
            json!(8),
        ),
        (
            br#"{"jsonrpc":"2.0","id":"req-9","method":"prompts/get","params":{"name":["bad"]}}"#,
            json!("req-9"),
        ),
        (
            br#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":{"nested":true}}}"#,
            json!(10),
        ),
    ];
    for (payload, expected_id) in cases {
        let McpDispatchOutcome::Response {
            body,
            new_session_id,
        } = registry.handle_json_bytes(payload, None, &cfg).await
        else {
            panic!("expected error response");
        };
        assert_eq!(new_session_id, None);
        let parsed: Value = from_slice(&body).unwrap();
        assert_eq!(parsed["id"], expected_id);
        assert_eq!(parsed["error"]["code"], MCP_ERR_INVALID_PARAMS);
    }
}

#[test]
fn test_mcp_fn_helpers_and_error_display() {
    assert_eq!(McpError::InvalidParams("bad".to_owned()).to_string(), "bad");
    assert_eq!(McpError::NotFound("miss".to_owned()).to_string(), "miss");
    assert_eq!(McpError::Internal("err".to_owned()).to_string(), "err");
    let empty_req: Request = Request::default();
    assert_eq!(request_header_back(&empty_req, ORIGIN), None);
    let mut header_req: Request = Request::default();
    set_req_header(&mut header_req, ORIGIN, "https://one.example");
    assert_eq!(
        request_header_back(&header_req, MCP_SESSION_ID_HEADER),
        None
    );
    assert_eq!(
        request_header_back(&header_req, ORIGIN),
        Some("https://one.example")
    );
    assert_eq!(parse_mcp_session_key("short"), None);
    assert_eq!(
        parse_mcp_session_key("bad-pref-00000000000000000000000000000000"),
        None
    );
    assert_eq!(
        parse_mcp_session_key("mcp-sess-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"),
        None
    );
    let (minted_key, minted_id): (u128, String) = mint_mcp_session_id(7, 1, 9);
    assert_eq!(parse_mcp_session_key(&minted_id), Some(minted_key));
    let mut num_buf: Vec<u8> = Vec::new();
    push_i64_json(0, &mut num_buf);
    num_buf.push(b',');
    push_i64_json(42, &mut num_buf);
    num_buf.push(b',');
    push_i64_json(-12345, &mut num_buf);
    assert_eq!(from_utf8(&num_buf).unwrap(), "0,42,-12345");
    assert!(!has_json_escape_bytes(b"abcdefghijkl"));
    assert!(has_json_escape_bytes(b"abcde\nfg"));
    assert!(has_json_escape_bytes(b"abcde\"fg"));
    assert!(has_json_escape_bytes(b"abcde\\fg"));
    assert!(!has_json_escape_bytes(b"abc"));
    assert!(has_json_escape_bytes(b"a\nb"));
    assert!(has_json_escape_bytes(b"a\"b"));
    assert!(has_json_escape_bytes(b"a\\b"));
    let mut str_buf: Vec<u8> = Vec::new();
    push_json_str_fast("plain", &mut str_buf);
    push_json_str_fast("a\"b\\c\n", &mut str_buf);
    assert_eq!(from_utf8(&str_buf).unwrap(), "\"plain\"\"a\\\"b\\\\c\\n\"");
    let mut id_buf: Vec<u8> = Vec::new();
    push_mcp_id_json(&McpRpcId::Null, &mut id_buf);
    id_buf.push(b',');
    push_mcp_id_json(&McpRpcId::U64(7), &mut id_buf);
    id_buf.push(b',');
    push_mcp_id_json(&McpRpcId::I64(-9), &mut id_buf);
    id_buf.push(b',');
    push_mcp_id_json(&McpRpcId::Str(Cow::Borrowed("s")), &mut id_buf);
    id_buf.push(b',');
    push_mcp_id_json(&McpRpcId::Other(json!(true)), &mut id_buf);
    assert_eq!(from_utf8(&id_buf).unwrap(), "null,7,-9,\"s\",true");
    let ping_bytes: Vec<u8> = mcp_json_ping(&McpRpcId::U64(1));
    assert_eq!(
        from_utf8(&ping_bytes).unwrap(),
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}"
    );
    let raw_bytes: Vec<u8> = mcp_json_raw_result(&McpRpcId::U64(2), b"{\"ok\":true}");
    assert_eq!(
        from_utf8(&raw_bytes).unwrap(),
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"ok\":true}}"
    );
    let fail_bytes: Vec<u8> = mcp_json_success(&McpRpcId::U64(3), FailingSerialize);
    assert_eq!(
        from_utf8(&fail_bytes).unwrap(),
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":null}"
    );
    let empty_origins: [String; 0] = [];
    assert!(is_origin_allowed(
        Some("https://any.example"),
        &empty_origins
    ));
    let origins: [String; 1] = ["https://trusted.example".to_owned()];
    assert!(is_origin_allowed(None, &origins));
    assert!(is_origin_allowed(
        Some(" https://TRUSTED.example "),
        &origins
    ));
    assert!(!is_origin_allowed(Some("https://evil.example"), &origins));
}

#[test]
fn test_mcp_serde_visitors_and_all_json_shapes() {
    let borrowed: McpBorrowStr<'_> = from_slice(br#""plain""#).unwrap();
    assert_eq!(borrowed.0.as_ref(), "plain");
    let escaped: McpBorrowStr<'_> = from_slice(br#""a\nb""#).unwrap();
    assert_eq!(escaped.0.as_ref(), "a\nb");
    let owned: McpBorrowStr<'_> =
        McpBorrowStr::deserialize(Value::String("owned".to_owned())).unwrap();
    assert_eq!(owned.0.as_ref(), "owned");
    assert!(from_slice::<McpBorrowStr<'_>>(b"123").is_err());
    let opt_b: McpOptBorrowStr<'_> = from_slice(br#""p""#).unwrap();
    assert_eq!(opt_b.0.as_deref(), Some("p"));
    let opt_s: McpOptBorrowStr<'_> = from_slice(br#""a\nb""#).unwrap();
    assert_eq!(opt_s.0.as_deref(), Some("a\nb"));
    let opt_o: McpOptBorrowStr<'_> =
        McpOptBorrowStr::deserialize(Value::String("owned".to_owned())).unwrap();
    assert_eq!(opt_o.0.as_deref(), Some("owned"));
    for raw in [
        b"null".as_slice(),
        b"true",
        b"-5",
        b"5",
        b"1.5",
        b"[1,2]",
        b"{\"a\":1}",
    ] {
        let opt_none: McpOptBorrowStr<'_> = from_slice(raw).unwrap();
        assert!(opt_none.0.is_none());
    }
    assert!(
        McpOptBorrowStrVisitor
            .visit_bytes::<serde_json::Error>(b"")
            .is_err()
    );
    assert!(
        McpRpcFieldVisitor
            .visit_u64::<serde_json::Error>(0)
            .is_err()
    );
    assert!(matches!(
        from_slice::<McpRpcId<'_>>(b"null").unwrap(),
        McpRpcId::Null
    ));
    assert!(matches!(
        from_slice::<McpRpcId<'_>>(b"7").unwrap(),
        McpRpcId::U64(7)
    ));
    assert!(matches!(
        from_slice::<McpRpcId<'_>>(b"-7").unwrap(),
        McpRpcId::I64(-7)
    ));
    assert!(matches!(
        from_slice::<McpRpcId<'_>>(br#""s""#).unwrap(),
        McpRpcId::Str(_)
    ));
    assert!(matches!(
        from_slice::<McpRpcId<'_>>(br#""a\nb""#).unwrap(),
        McpRpcId::Str(_)
    ));
    assert!(matches!(
        McpRpcId::deserialize(Value::String("owned".to_owned())).unwrap(),
        McpRpcId::Str(_)
    ));
    assert!(matches!(
        from_slice::<McpRpcId<'_>>(b"true").unwrap(),
        McpRpcId::Other(_)
    ));
    assert!(matches!(
        from_slice::<McpRpcId<'_>>(b"1.5").unwrap(),
        McpRpcId::Other(_)
    ));
    assert!(matches!(
        McpRpcIdVisitor
            .visit_f64::<serde_json::Error>(f64::NAN)
            .unwrap(),
        McpRpcId::Null
    ));
    assert!(from_slice::<McpRpcId<'_>>(b"[]").is_err());
    assert!(
        McpNamedParamsFieldVisitor
            .visit_u64::<serde_json::Error>(0)
            .is_err()
    );
    assert!(
        McpNamedParamsVisitor
            .visit_bytes::<serde_json::Error>(b"")
            .is_err()
    );
    let named_ok: McpNamedParamsSeed<'_> =
        from_slice(br#"{"name":"t","arguments":{"x":1},"extra":true}"#).unwrap();
    assert!(matches!(named_ok.0, McpParsedParams::Named { .. }));
    for raw in [
        b"null".as_slice(),
        b"true",
        b"-1",
        b"1",
        b"1.5",
        br#""s""#,
        b"[1,2]",
    ] {
        let inv: McpNamedParamsSeed<'_> = from_slice(raw).unwrap();
        assert!(matches!(inv.0, McpParsedParams::Invalid));
    }
    assert!(
        McpUriParamsFieldVisitor
            .visit_u64::<serde_json::Error>(0)
            .is_err()
    );
    assert!(
        McpUriParamsVisitor
            .visit_bytes::<serde_json::Error>(b"")
            .is_err()
    );
    let uri_ok: McpUriParamsSeed<'_> = from_slice(br#"{"uri":"urn:mcp:a","extra":1}"#).unwrap();
    assert!(matches!(uri_ok.0, McpParsedParams::Uri { uri: Some(_) }));
    for raw in [
        b"null".as_slice(),
        b"true",
        b"-1",
        b"1",
        b"1.5",
        br#""s""#,
        b"[1,2]",
    ] {
        let inv: McpUriParamsSeed<'_> = from_slice(raw).unwrap();
        assert!(matches!(inv.0, McpParsedParams::Invalid));
    }
    assert!(from_slice::<McpRpcRequest<'_>>(b"[]").is_err());
}

#[tokio::test]
async fn test_mcp_config_builders_registry_scaling_lists_errors_and_raw_params() {
    let cfg: McpServerConfig = McpServerConfig::default()
        .with_name("custom-mcp")
        .with_version("2.0.0")
        .with_endpoint("/custom-mcp")
        .with_allowed_origins(vec!["https://a.example".to_owned()])
        .with_max_sessions(16)
        .with_max_body_size(4096)
        .with_session_ttl_ms(60_000);
    assert_eq!(cfg.get_name(), "custom-mcp");
    assert_eq!(cfg.get_version(), "2.0.0");
    assert_eq!(cfg.get_endpoint(), "/custom-mcp");
    assert_eq!(cfg.get_max_sessions(), 16usize);
    assert_eq!(cfg.get_max_body_size(), 4096usize);
    assert_eq!(cfg.get_session_ttl_ms(), 60_000u64);
    let err_res: McpToolResult = McpToolResult::error_text("failed");
    assert!(err_res.get_is_error());
    let mut registry: McpRegistry = McpRegistry::default();
    registry.register_tool(
        McpTool {
            name: "t0".to_owned(),
            description: "v1".to_owned(),
            input_schema: json!({}),
        },
        |_: Value| async move { Ok(McpToolResult::text("v1")) },
    );
    registry.register_tool(
        McpTool {
            name: "t0".to_owned(),
            description: "v2".to_owned(),
            input_schema: json!({}),
        },
        |_: Value| async move { Ok(McpToolResult::text("v2")) },
    );
    registry.register_resource(
        McpResource {
            uri: "urn:mcp:r0".to_owned(),
            name: "r0".to_owned(),
            description: "v1".to_owned(),
            mime_type: "text/plain".to_owned(),
        },
        |uri: String| async move {
            Ok(McpResourceContent {
                uri,
                mime_type: "text/plain".to_owned(),
                text: "v1".to_owned(),
            })
        },
    );
    registry.register_resource(
        McpResource {
            uri: "urn:mcp:r0".to_owned(),
            name: "r0".to_owned(),
            description: "v2".to_owned(),
            mime_type: "text/plain".to_owned(),
        },
        |uri: String| async move {
            Ok(McpResourceContent {
                uri,
                mime_type: "text/plain".to_owned(),
                text: "v2".to_owned(),
            })
        },
    );
    registry.register_prompt(
        McpPrompt {
            name: "p0".to_owned(),
            description: "v1".to_owned(),
            arguments: Vec::new(),
        },
        |_: Value| async move { Ok(json!({"v": 1})) },
    );
    registry.register_prompt(
        McpPrompt {
            name: "p0".to_owned(),
            description: "v2".to_owned(),
            arguments: Vec::new(),
        },
        |_: Value| async move { Ok(json!({"v": 2})) },
    );
    let small_miss_cases: [&[u8]; 3] = [
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"missing"}}"#,
        br#"{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"urn:mcp:missing"}}"#,
        br#"{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":"missing"}}"#,
    ];
    for payload in small_miss_cases {
        let McpDispatchOutcome::Response { body, .. } =
            registry.handle_json_bytes(payload, None, &cfg).await
        else {
            panic!("expected not found response");
        };
        let v: Value = from_slice(&body).unwrap();
        assert_eq!(v["error"]["code"], MCP_ERR_METHOD_NOT_FOUND);
    }
    for i in 1..=7usize {
        let tname: String = format!("t{i}");
        let ruri: String = format!("urn:mcp:r{i}");
        let pname: String = format!("p{i}");
        registry.register_tool(
            McpTool {
                name: tname,
                description: "d".to_owned(),
                input_schema: json!({}),
            },
            move |_: Value| async move {
                match i {
                    1 => Err(McpError::InvalidParams("tp".to_owned())),
                    2 => Err(McpError::NotFound("tn".to_owned())),
                    3 => Err(McpError::Internal("ti".to_owned())),
                    _ => Ok(McpToolResult::text("ok")),
                }
            },
        );
        registry.register_resource(
            McpResource {
                uri: ruri,
                name: "rn".to_owned(),
                description: "d".to_owned(),
                mime_type: "text/plain".to_owned(),
            },
            move |uri: String| async move {
                match i {
                    1 => Err(McpError::InvalidParams("rp".to_owned())),
                    2 => Err(McpError::NotFound("rn".to_owned())),
                    3 => Err(McpError::Internal("ri".to_owned())),
                    _ => Ok(McpResourceContent {
                        uri,
                        mime_type: "text/plain".to_owned(),
                        text: "ok".to_owned(),
                    }),
                }
            },
        );
        registry.register_prompt(
            McpPrompt {
                name: pname,
                description: "d".to_owned(),
                arguments: Vec::new(),
            },
            move |_: Value| async move {
                match i {
                    1 => Err(McpError::InvalidParams("pp".to_owned())),
                    2 => Err(McpError::NotFound("pn".to_owned())),
                    3 => Err(McpError::Internal("pi".to_owned())),
                    _ => Ok(json!({"ok": true})),
                }
            },
        );
    }
    for method in ["tools/list", "resources/list", "prompts/list"] {
        let req: String =
            format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{method}\",\"params\":{{}}}}");
        let McpDispatchOutcome::Response { body: b1, .. } =
            registry.handle_json_bytes(req.as_bytes(), None, &cfg).await
        else {
            panic!("expected list response");
        };
        let McpDispatchOutcome::Response { body: b2, .. } =
            registry.handle_json_bytes(req.as_bytes(), None, &cfg).await
        else {
            panic!("expected cached list response");
        };
        assert_eq!(b1, b2);
    }
    let err_cases: [(&[u8], i64); 19] = [
        (b"{bad", MCP_ERR_PARSE),
        (b"[]", MCP_ERR_INVALID_REQUEST),
        (br#"{"jsonrpc":"2.0","id":1}"#, MCP_ERR_INVALID_REQUEST),
        (
            br#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#,
            MCP_ERR_INVALID_REQUEST,
        ),
        (
            br#"{"jsonrpc":"2.0","id":1,"method":"unknown/op","params":{}}"#,
            MCP_ERR_METHOD_NOT_FOUND,
        ),
        (
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t1"}}"#,
            MCP_ERR_INVALID_PARAMS,
        ),
        (
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t2"}}"#,
            MCP_ERR_METHOD_NOT_FOUND,
        ),
        (
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t3"}}"#,
            MCP_ERR_INTERNAL,
        ),
        (
            br#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"urn:mcp:r1"}}"#,
            MCP_ERR_INVALID_PARAMS,
        ),
        (
            br#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"urn:mcp:r2"}}"#,
            MCP_ERR_METHOD_NOT_FOUND,
        ),
        (
            br#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"urn:mcp:r3"}}"#,
            MCP_ERR_INTERNAL,
        ),
        (
            br#"{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"p1"}}"#,
            MCP_ERR_INVALID_PARAMS,
        ),
        (
            br#"{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"p2"}}"#,
            MCP_ERR_METHOD_NOT_FOUND,
        ),
        (
            br#"{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"p3"}}"#,
            MCP_ERR_INTERNAL,
        ),
        (
            br#"{"jsonrpc":"2.0","params":{"name":1},"id":1,"method":"tools/call"}"#,
            MCP_ERR_INVALID_PARAMS,
        ),
        (
            br#"{"jsonrpc":"2.0","params":{"uri":1},"id":1,"method":"resources/read"}"#,
            MCP_ERR_INVALID_PARAMS,
        ),
        (
            br#"{"jsonrpc":"2.0","params":{"name":1},"id":1,"method":"prompts/get"}"#,
            MCP_ERR_INVALID_PARAMS,
        ),
        (
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"no_such_large"}}"#,
            MCP_ERR_METHOD_NOT_FOUND,
        ),
        (
            br#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"urn:mcp:no_such_large"}}"#,
            MCP_ERR_METHOD_NOT_FOUND,
        ),
    ];
    for (payload, expected_code) in err_cases {
        let McpDispatchOutcome::Response { body, .. } =
            registry.handle_json_bytes(payload, None, &cfg).await
        else {
            panic!("expected error response");
        };
        let v: Value = from_slice(&body).unwrap();
        assert_eq!(v["error"]["code"], expected_code);
    }
    let raw_ok_cases: [&[u8]; 4] = [
        br#"{"jsonrpc":"2.0","params":{"name":"t4"},"id":1,"method":"tools/call"}"#,
        br#"{"jsonrpc":"2.0","params":{"uri":"urn:mcp:r4"},"id":2,"method":"resources/read"}"#,
        br#"{"jsonrpc":"2.0","params":{"name":"p4"},"id":3,"method":"prompts/get"}"#,
        br#"{"jsonrpc":"2.0","id":4,"method":"ping","extra":123}"#,
    ];
    for payload in raw_ok_cases {
        let McpDispatchOutcome::Response { body, .. } =
            registry.handle_json_bytes(payload, None, &cfg).await
        else {
            panic!("expected ok response");
        };
        let v: Value = from_slice(&body).unwrap();
        assert!(v.get("result").is_some());
    }
    assert_eq!(
        registry
            .handle_json_bytes(
                br#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}"#,
                None,
                &cfg
            )
            .await,
        McpDispatchOutcome::Accepted
    );
    assert_eq!(
        registry
            .handle_json_bytes(br#"{"jsonrpc":"2.0","method":"ping"}"#, None, &cfg)
            .await,
        McpDispatchOutcome::Accepted
    );
    let McpDispatchOutcome::Response { body: miss_p, .. } = registry
        .handle_json_bytes(
            br#"{"jsonrpc":"2.0","id":5,"method":"prompts/get","params":{"name":"no_such_large"}}"#,
            None,
            &cfg,
        )
        .await
    else {
        panic!("expected missing prompt error");
    };
    let miss_p_val: Value = from_slice(&miss_p).unwrap();
    assert_eq!(miss_p_val["error"]["code"], MCP_ERR_METHOD_NOT_FOUND);
}

#[tokio::test]
async fn test_mcp_session_lifecycle_ttl_purge_and_concurrency() {
    let registry: McpRegistry = McpRegistry::new();
    let cfg_no_ttl: McpServerConfig = McpServerConfig::default()
        .with_max_sessions(1)
        .with_session_ttl_ms(0);
    assert!(!registry.close_session("mcp-sess-00000000000000000000000000000000"));
    assert_eq!(registry.purge_expired_sessions(0), 0usize);
    assert_eq!(registry.purge_expired_sessions(1000), 0usize);
    assert_eq!(
        registry
            .handle_json_bytes(
                br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
                Some("mcp-sess-00000000000000000000000000000000"),
                &cfg_no_ttl
            )
            .await,
        McpDispatchOutcome::UnknownSession
    );
    let init_req: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let McpDispatchOutcome::Response {
        new_session_id: Some(sid),
        ..
    } = registry
        .handle_json_bytes(init_req, None, &cfg_no_ttl)
        .await
    else {
        panic!("expected session");
    };
    assert!(!registry.close_session("malformed"));
    assert!(!registry.close_session("mcp-sess-00000000000000000000000000000000"));
    assert_eq!(
        registry
            .handle_json_bytes(
                br#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
                Some("mcp-sess-00000000000000000000000000000000"),
                &cfg_no_ttl
            )
            .await,
        McpDispatchOutcome::UnknownSession
    );
    assert!(matches!(
        registry
            .handle_json_bytes(
                br#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#,
                Some(&sid),
                &cfg_no_ttl
            )
            .await,
        McpDispatchOutcome::Response { .. }
    ));
    assert_eq!(
        registry
            .handle_json_bytes(init_req, None, &cfg_no_ttl)
            .await,
        McpDispatchOutcome::SessionLimitReached
    );
    let key: u128 = parse_mcp_session_key(&sid).unwrap();
    let shard_idx: usize = mcp_session_shard_index(key);
    let expired_at: Instant = Instant::now()
        .checked_sub(Duration::from_secs(5))
        .unwrap_or_else(Instant::now);
    {
        let mut map: RwLockWriteGuard<'_, McpSessionMap> =
            registry.session_shards[shard_idx].map.write().unwrap();
        map.insert(key, expired_at);
    }
    let cfg_ttl: McpServerConfig = McpServerConfig::default()
        .with_max_sessions(1)
        .with_session_ttl_ms(100);
    let McpDispatchOutcome::Response {
        new_session_id: Some(sid2),
        ..
    } = registry.handle_json_bytes(init_req, None, &cfg_ttl).await
    else {
        panic!("expected reclaimed session");
    };
    let key2: u128 = parse_mcp_session_key(&sid2).unwrap();
    let shard2: usize = mcp_session_shard_index(key2);
    {
        let mut map: RwLockWriteGuard<'_, McpSessionMap> =
            registry.session_shards[shard2].map.write().unwrap();
        map.insert(key2, expired_at);
    }
    assert_eq!(registry.purge_expired_sessions(100), 1usize);
    assert_eq!(registry.session_count(), 0usize);
    let race_reg: Arc<McpRegistry> = Arc::new(McpRegistry::new());
    for _ in 0..4usize {
        let (rk, rsid): (u128, String) = mint_mcp_session_id(99, 1, 2);
        let rshard: usize = mcp_session_shard_index(rk);
        {
            let mut map: RwLockWriteGuard<'_, McpSessionMap> =
                race_reg.session_shards[rshard].map.write().unwrap();
            map.insert(rk, expired_at);
        }
        race_reg.session_count.store(2, Ordering::Relaxed);
        let hold_read: RwLockReadGuard<'_, McpSessionMap> =
            race_reg.session_shards[rshard].map.read().unwrap();
        let mut handles: Vec<JoinHandle<()>> = Vec::with_capacity(4);
        for _ in 0..4usize {
            let reg_c: Arc<McpRegistry> = Arc::clone(&race_reg);
            let sid_c: String = rsid.clone();
            let cfg_c: McpServerConfig = cfg_ttl.clone();
            handles.push(thread::spawn(move || {
                let _: McpPreparedDispatch<'_> = reg_c.prepare_dispatch(
                    br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
                    Some(&sid_c),
                    &cfg_c,
                );
            }));
        }
        thread::sleep(Duration::from_millis(5));
        drop(hold_read);
        for handle in handles {
            assert!(handle.join().is_ok());
        }
        assert_eq!(race_reg.session_count(), 1usize);
    }
    let cas_reg: Arc<McpRegistry> = Arc::new(McpRegistry::new());
    let cas_cfg: Arc<McpServerConfig> = Arc::new(
        McpServerConfig::default()
            .with_max_sessions(4000)
            .with_session_ttl_ms(0),
    );
    let cas_bar: Arc<Barrier> = Arc::new(Barrier::new(4));
    let mut cas_handles: Vec<JoinHandle<()>> = Vec::with_capacity(4);
    for _ in 0..4usize {
        let reg_c: Arc<McpRegistry> = Arc::clone(&cas_reg);
        let cfg_c: Arc<McpServerConfig> = Arc::clone(&cas_cfg);
        let bar_c: Arc<Barrier> = Arc::clone(&cas_bar);
        cas_handles.push(thread::spawn(move || {
            bar_c.wait();
            for _ in 0..500usize {
                let _: McpPreparedDispatch<'_> = reg_c.prepare_dispatch(
                    br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
                    None,
                    &cfg_c,
                );
            }
        }));
    }
    for handle in cas_handles {
        assert!(handle.join().is_ok());
    }
    assert_eq!(cas_reg.session_count(), 2000usize);
}

#[tokio::test]
async fn test_mcp_plugin_and_hook_lifecycle() {
    if env::var("HL_MCP_SUBPROC").is_ok() {
        return;
    }
    let (mut stream, _client): (Stream, TcpStream) = make_test_stream().await;
    let mut uninit_ctx: Context = Context::default();
    uninit_ctx
        .get_mut_request()
        .set_path(DEFAULT_MCP_ENDPOINT.to_owned());
    assert!(McpPlugin::get().is_none());
    assert_eq!(
        McpHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let uninit_hook: McpHook = McpHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        uninit_hook.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );
    let cfg: McpServerConfig = McpServerConfig::default()
        .with_allowed_origins(vec!["https://trusted.example".to_owned()])
        .with_max_sessions(1)
        .with_max_body_size(256);
    let plugin: &'static McpPlugin = McpPlugin::init(cfg, McpRegistry::new());
    assert!(McpPlugin::get().is_some());
    assert_eq!(plugin.get_config().get_endpoint(), DEFAULT_MCP_ENDPOINT);
    assert_eq!(plugin.get_registry().session_count(), 0usize);
    let mut other_ctx: Context = Context::default();
    other_ctx.get_mut_request().set_path("/other".to_owned());
    assert_eq!(
        McpHook::try_handle_sync(&mut stream, &mut other_ctx),
        Some(Status::Continue)
    );
    let other_hook: McpHook = McpHook::new(&mut stream, &mut other_ctx).await;
    assert_eq!(
        other_hook.handle(&mut stream, &mut other_ctx).await,
        Status::Continue
    );
    let mut match_ctx: Context = Context::default();
    match_ctx
        .get_mut_request()
        .set_path(DEFAULT_MCP_ENDPOINT.to_owned());
    assert_eq!(McpHook::try_handle_sync(&mut stream, &mut match_ctx), None);
    let mut evil_ctx: Context = Context::default();
    evil_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path(DEFAULT_MCP_ENDPOINT.to_owned());
    set_req_header(evil_ctx.get_mut_request(), ORIGIN, "https://evil.example");
    let h_evil: McpHook = McpHook::new(&mut stream, &mut evil_ctx).await;
    assert_eq!(
        h_evil.handle(&mut stream, &mut evil_ctx).await,
        Status::Reject
    );
    assert_eq!(
        evil_ctx.get_response().get_status_code(),
        HttpStatus::Forbidden.code()
    );
    let mut get_ctx: Context = Context::default();
    get_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path(DEFAULT_MCP_ENDPOINT.to_owned());
    set_req_header(get_ctx.get_mut_request(), ORIGIN, "https://trusted.example");
    let h_get: McpHook = McpHook::new(&mut stream, &mut get_ctx).await;
    assert_eq!(
        h_get.handle(&mut stream, &mut get_ctx).await,
        Status::Reject
    );
    assert_eq!(
        get_ctx.get_response().get_status_code(),
        HttpStatus::MethodNotAllowed.code()
    );
    let mut big_ctx: Context = Context::default();
    big_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path(DEFAULT_MCP_ENDPOINT.to_owned())
        .set_body(vec![b'a'; 300]);
    let h_big: McpHook = McpHook::new(&mut stream, &mut big_ctx).await;
    assert_eq!(
        h_big.handle(&mut stream, &mut big_ctx).await,
        Status::Reject
    );
    assert_eq!(
        big_ctx.get_response().get_status_code(),
        HttpStatus::PayloadTooLarge.code()
    );
    let mut del_missing_ctx: Context = Context::default();
    del_missing_ctx
        .get_mut_request()
        .set_method(Method::Delete)
        .set_path(DEFAULT_MCP_ENDPOINT.to_owned());
    let h_del_missing: McpHook = McpHook::new(&mut stream, &mut del_missing_ctx).await;
    assert_eq!(
        h_del_missing
            .handle(&mut stream, &mut del_missing_ctx)
            .await,
        Status::Reject
    );
    assert_eq!(
        del_missing_ctx.get_response().get_status_code(),
        HttpStatus::NotFound.code()
    );
    let mut init_ctx: Context = Context::default();
    init_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path(DEFAULT_MCP_ENDPOINT.to_owned())
        .set_body(br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#.to_vec());
    let h_init: McpHook = McpHook::new(&mut stream, &mut init_ctx).await;
    assert_eq!(
        h_init.handle(&mut stream, &mut init_ctx).await,
        Status::Reject
    );
    assert_eq!(
        init_ctx.get_response().get_status_code(),
        HttpStatus::Ok.code()
    );
    let sid: String = init_ctx
        .get_response()
        .try_get_header_back(MCP_SESSION_ID_HEADER)
        .unwrap();
    let mut ping_ctx: Context = Context::default();
    ping_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path(DEFAULT_MCP_ENDPOINT.to_owned())
        .set_body(br#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#.to_vec());
    set_req_header(
        ping_ctx.get_mut_request(),
        MCP_SESSION_ID_HEADER,
        sid.as_str(),
    );
    let h_ping: McpHook = McpHook::new(&mut stream, &mut ping_ctx).await;
    assert_eq!(
        h_ping.handle(&mut stream, &mut ping_ctx).await,
        Status::Reject
    );
    assert_eq!(
        ping_ctx.get_response().get_status_code(),
        HttpStatus::Ok.code()
    );
    let mut notif_ctx: Context = Context::default();
    notif_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path(DEFAULT_MCP_ENDPOINT.to_owned())
        .set_body(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_vec());
    set_req_header(
        notif_ctx.get_mut_request(),
        MCP_SESSION_ID_HEADER,
        sid.as_str(),
    );
    let h_notif: McpHook = McpHook::new(&mut stream, &mut notif_ctx).await;
    assert_eq!(
        h_notif.handle(&mut stream, &mut notif_ctx).await,
        Status::Reject
    );
    assert_eq!(
        notif_ctx.get_response().get_status_code(),
        HttpStatus::Accepted.code()
    );
    let mut unk_ctx: Context = Context::default();
    unk_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path(DEFAULT_MCP_ENDPOINT.to_owned())
        .set_body(br#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#.to_vec());
    set_req_header(
        unk_ctx.get_mut_request(),
        MCP_SESSION_ID_HEADER,
        "unknown-sid",
    );
    let h_unk: McpHook = McpHook::new(&mut stream, &mut unk_ctx).await;
    assert_eq!(
        h_unk.handle(&mut stream, &mut unk_ctx).await,
        Status::Reject
    );
    assert_eq!(
        unk_ctx.get_response().get_status_code(),
        HttpStatus::NotFound.code()
    );
    let mut lim_ctx: Context = Context::default();
    lim_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path(DEFAULT_MCP_ENDPOINT.to_owned())
        .set_body(br#"{"jsonrpc":"2.0","id":4,"method":"initialize","params":{}}"#.to_vec());
    let h_lim: McpHook = McpHook::new(&mut stream, &mut lim_ctx).await;
    assert_eq!(
        h_lim.handle(&mut stream, &mut lim_ctx).await,
        Status::Reject
    );
    assert_eq!(
        lim_ctx.get_response().get_status_code(),
        HttpStatus::ServiceUnavailable.code()
    );
    let mut del_ok_ctx: Context = Context::default();
    del_ok_ctx
        .get_mut_request()
        .set_method(Method::Delete)
        .set_path(DEFAULT_MCP_ENDPOINT.to_owned());
    set_req_header(
        del_ok_ctx.get_mut_request(),
        MCP_SESSION_ID_HEADER,
        sid.as_str(),
    );
    let h_del_ok: McpHook = McpHook::new(&mut stream, &mut del_ok_ctx).await;
    assert_eq!(
        h_del_ok.handle(&mut stream, &mut del_ok_ctx).await,
        Status::Reject
    );
    assert_eq!(
        del_ok_ctx.get_response().get_status_code(),
        HttpStatus::NoContent.code()
    );
    let exe: PathBuf = env::current_exe().unwrap();
    let status: ExitStatus = Command::new(&exe)
        .arg("test_mcp_hook_subproc_open_origins")
        .env("HL_MCP_SUBPROC", "open_origins")
        .status()
        .unwrap();
    assert!(status.success());
}

#[tokio::test]
async fn test_mcp_hook_subproc_open_origins() {
    if env::var("HL_MCP_SUBPROC").as_deref() != Ok("open_origins") {
        return;
    }
    let (mut stream, _client): (Stream, TcpStream) = make_test_stream().await;
    let _: &'static McpPlugin = McpPlugin::init(McpServerConfig::default(), McpRegistry::new());
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(Method::Post)
        .set_path(DEFAULT_MCP_ENDPOINT.to_owned())
        .set_body(br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#.to_vec());
    set_req_header(ctx.get_mut_request(), ORIGIN, "https://any.example");
    let hook: McpHook = McpHook::new(&mut stream, &mut ctx).await;
    assert_eq!(hook.handle(&mut stream, &mut ctx).await, Status::Reject);
    assert_eq!(ctx.get_response().get_status_code(), HttpStatus::Ok.code());
}

#[test]
fn test_mcp_fast_parser_edge_cases() {
    assert_eq!(skip_mcp_ws(b" \t\n\rx", 0), 4usize);
    assert_eq!(parse_mcp_plain_ascii(b"\"ok\"", 0), Some(("ok", 4usize)));
    assert_eq!(
        parse_mcp_plain_ascii(b"\"0123456789abcdef0123456789abcdef\"", 0),
        Some(("0123456789abcdef0123456789abcdef", 34usize))
    );
    assert_eq!(
        parse_mcp_plain_ascii(b"\"0123456789abcdef\"tail", 0),
        Some(("0123456789abcdef", 18usize))
    );
    assert_eq!(
        parse_mcp_plain_ascii(b"\"0123456789abcd\"tail", 0),
        Some(("0123456789abcd", 16usize))
    );
    assert!(parse_mcp_plain_ascii(b"\"0123456789abcde\\n\"tail", 0).is_none());
    assert!(parse_mcp_plain_ascii(b"\"0123456789abcde\x01\"tail", 0).is_none());
    assert!(parse_mcp_plain_ascii(b"\"0123456789abcde\x80\"tail", 0).is_none());
    assert!(!has_json_escape_bytes(b"0123456789abcdef0123456789abcdef"));
    assert!(has_json_escape_bytes(b"0123456789abcde\n0123456789abcdef"));
    assert!(has_json_escape_bytes(b"0123456789abcde\"0123456789abcdef"));
    assert!(has_json_escape_bytes(b"0123456789abcde\\0123456789abcdef"));
    assert!(!has_json_escape_bytes(
        b"0123456789abcdef\xc3\xa90123456789abcdef"
    ));
    assert!(parse_mcp_plain_ascii(b"", 0).is_none());
    assert!(parse_mcp_plain_ascii(b"abc", 0).is_none());
    assert!(parse_mcp_plain_ascii(b"\"unterminated", 0).is_none());
    assert!(parse_mcp_plain_ascii(b"\"a\x01b\"", 0).is_none());
    assert!(parse_mcp_plain_ascii(b"\"a\\nb\"", 0).is_none());
    assert!(parse_mcp_plain_ascii(b"\"a\xc3\xa9\"", 0).is_none());
    assert_eq!(parse_mcp_u64(b"0", 0), Some((0u64, 1usize)));
    assert_eq!(parse_mcp_u64(b"0,", 0), Some((0u64, 1usize)));
    assert!(parse_mcp_u64(b"01", 0).is_none());
    assert!(parse_mcp_u64(b"0.5", 0).is_none());
    assert!(parse_mcp_u64(b"0e1", 0).is_none());
    assert!(parse_mcp_u64(b"0E1", 0).is_none());
    assert_eq!(parse_mcp_u64(b"42", 0), Some((42u64, 2usize)));
    assert_eq!(parse_mcp_u64(b"42,", 0), Some((42u64, 2usize)));
    assert!(parse_mcp_u64(b"1.5", 0).is_none());
    assert!(parse_mcp_u64(b"1e2", 0).is_none());
    assert!(parse_mcp_u64(b"1E2", 0).is_none());
    assert!(parse_mcp_u64(b"x", 0).is_none());
    assert!(parse_mcp_u64(b"99999999999999999999999999", 0).is_none());
    assert!(try_parse_mcp_request_fast(b"[]").is_none());
    assert!(try_parse_mcp_request_fast(b"{}").is_none());
    assert!(try_parse_mcp_request_fast(b"{\"jsonrpc\" \"2.0\"}").is_none());
    assert!(try_parse_mcp_request_fast(b"{\"jsonrpc\":\"2.0\",\"jsonrpc\":\"2.0\"}").is_none());
    assert!(try_parse_mcp_request_fast(b"{\"method\":\"ping\",\"method\":\"ping\"}").is_none());
    assert!(try_parse_mcp_request_fast(b"{\"id\":1,\"id\":2}").is_none());
    assert!(try_parse_mcp_request_fast(b"{\"id\":1 \"method\":\"ping\"}").is_none());
    assert!(try_parse_mcp_request_fast(b"{\"id\":1} extra").is_none());
    assert!(
        try_parse_mcp_request_fast(b"{\"jsonrpc\":\"2.0\",\"id\":\"s1\",\"method\":\"ping\"}")
            .is_some()
    );
    assert!(try_parse_mcp_request_fast(
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"resources/read\",\"params\":{\"uri\":\"file:///a\"}}"
    ).is_some());
    assert!(
        try_parse_mcp_request_fast(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"resources/read\",\"params\":{}}"
        )
        .is_some()
    );
    assert!(
        try_parse_mcp_request_fast(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"resources/read\",\"params\":123}"
        )
        .is_none()
    );
    assert!(try_parse_mcp_request_fast(
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"resources/read\",\"params\":{\"other\":\"x\"}}"
    ).is_none());
    assert!(try_parse_mcp_request_fast(
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"resources/read\",\"params\":{\"uri\" \"x\"}}"
    ).is_none());
    assert!(try_parse_mcp_request_fast(
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"resources/read\",\"params\":{\"uri\":\"x\",\"extra\":1}}"
    ).is_none());
    assert!(
        try_parse_mcp_request_fast(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{}}"
        )
        .is_some()
    );
    assert!(try_parse_mcp_request_fast(
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\"}}"
    ).is_some());
    assert!(try_parse_mcp_request_fast(
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{}}}"
    ).is_some());
    assert!(try_parse_mcp_request_fast(
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"prompts/get\",\"params\":{\"name\":\"p\",\"arguments\":{}}}"
    ).is_some());
    assert!(
        try_parse_mcp_request_fast(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":123}"
        )
        .is_none()
    );
    assert!(
        try_parse_mcp_request_fast(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\" \"a\"}}"
        )
        .is_none()
    );
    assert!(try_parse_mcp_request_fast(
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"a\",\"name\":\"b\"}}"
    ).is_none());
    assert!(try_parse_mcp_request_fast(
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"arguments\":123}}"
    ).is_none());
    assert!(try_parse_mcp_request_fast(
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"arguments\":{\"k\":1}}}"
    ).is_none());
    assert!(try_parse_mcp_request_fast(
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"a\" \"arguments\":{}}}"
    ).is_none());
    assert!(try_parse_mcp_request_fast(
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":1}}}}}}"
    ).is_none());
    assert!(try_parse_mcp_request_fast(
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"a\":1,\"b\":\"x\",\"c\":{}}}"
    ).is_some());
    assert!(
        try_parse_mcp_request_fast(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"a\" 1}}"
        )
        .is_none()
    );
    assert!(try_parse_mcp_request_fast(
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"a\":1 \"b\":2}}"
    ).is_none());
    assert!(
        try_parse_mcp_request_fast(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":true}"
        )
        .is_none()
    );
    assert!(
        try_parse_mcp_request_fast(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{},\"params\":{}}"
        )
        .is_none()
    );
    assert!(
        try_parse_mcp_request_fast(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"params\":{},\"method\":\"ping\"}"
        )
        .is_none()
    );
    assert!(try_parse_mcp_request_fast(
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"arguments\":{},\"arguments\":{}}}"
    ).is_none());
    let seq_req: McpRpcRequest<'_> =
        from_slice(br#"{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":[1,2]}}"#)
            .unwrap();
    assert!(matches!(
        seq_req.params,
        McpParsedParams::Named { name: None, .. }
    ));
    let map_req: McpRpcRequest<'_> = from_slice(
        br#"{"jsonrpc":"2.0","method":"resources/read","id":1,"params":{"uri":{"a":1}}}"#,
    )
    .unwrap();
    assert!(matches!(map_req.params, McpParsedParams::Uri { uri: None }));
    let esc_uri_req: McpRpcRequest<'_> = from_slice(
        br#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"urn:a\u0062","extra":1}}"#,
    )
    .unwrap();
    assert!(matches!(esc_uri_req.params, McpParsedParams::Uri { .. }));
    let esc_tool_req: McpRpcRequest<'_> = from_slice(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo\u0031","arguments":{"x":1},"extra":2}}"#,
    )
    .unwrap();
    assert!(matches!(esc_tool_req.params, McpParsedParams::Named { .. }));
    let bad_uri_req: McpRpcRequest<'_> =
        from_slice(br#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":42}"#).unwrap();
    assert!(matches!(bad_uri_req.params, McpParsedParams::Invalid));
    let bad_tool_req: McpRpcRequest<'_> =
        from_slice(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":42}"#).unwrap();
    assert!(matches!(bad_tool_req.params, McpParsedParams::Invalid));
    let init_fallback: McpRpcRequest<'_> =
        from_slice(br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"arr":[1,2]}}"#)
            .unwrap();
    assert!(matches!(init_fallback.params, McpParsedParams::None));
    assert!(parse_mcp_session_key("mcp-sess-0123456789abcdef0123456789abcdez").is_none());

    let mut req_small_hdr: Request = Request::default();
    set_req_header(&mut req_small_hdr, "x-test-1", "v1");
    assert_eq!(request_header_back(&req_small_hdr, "x-test-2"), None);
    let mut req_big_hdr: Request = Request::default();
    for idx in 0..20usize {
        set_req_header(&mut req_big_hdr, &format!("x-h-{idx}"), "v");
    }
    assert_eq!(request_header_back(&req_big_hdr, "x-missing"), None);
    assert_eq!(request_header_back(&req_big_hdr, "x-h-19"), Some("v"));

    let mut u64_buf: Vec<u8> = Vec::new();
    push_u64_json(5_000_000_000, &mut u64_buf);
    assert_eq!(u64_buf, b"5000000000");

    let mixed_res: McpToolResult = McpToolResult {
        content: vec![
            json!({"type": "text", "text": "hello"}),
            json!(42),
            json!({"type": "text"}),
            json!({"type": 1, "text": "a"}),
            json!({"type": "image", "text": "a"}),
            json!({"type": "text", "text": 99}),
        ],
        is_error: true,
    };
    let wire_mixed: Vec<u8> = mcp_json_tool_result(&McpRpcId::U64(7), &mixed_res);
    assert!(from_utf8(&wire_mixed).unwrap().contains("\"isError\":true"));

    assert_eq!(parse_mcp_flat_scalar(b"-42", 0), Some((json!(-42), 3usize)));
    assert_eq!(
        parse_mcp_flat_scalar(b"-9223372036854775808", 0),
        Some((json!(i64::MIN), 20usize))
    );
    assert!(parse_mcp_flat_scalar(b"-9223372036854775809", 0).is_none());
    assert_eq!(parse_mcp_flat_scalar(b"42", 0), Some((json!(42), 2usize)));
    assert_eq!(
        parse_mcp_flat_scalar(b"true", 0),
        Some((Value::Bool(true), 4usize))
    );
    assert!(parse_mcp_flat_scalar(b"truX", 0).is_none());
    assert_eq!(
        parse_mcp_flat_scalar(b"false", 0),
        Some((Value::Bool(false), 5usize))
    );
    assert!(parse_mcp_flat_scalar(b"falsX", 0).is_none());
    assert_eq!(
        parse_mcp_flat_scalar(b"null", 0),
        Some((Value::Null, 4usize))
    );
    assert!(parse_mcp_flat_scalar(b"nulX", 0).is_none());
    assert!(parse_mcp_flat_scalar(b"[1]", 0).is_none());
    assert!(parse_mcp_flat_scalar(b"", 0).is_none());
    assert!(parse_mcp_flat_args_obj(b"[]", 0).is_none());
    assert!(parse_mcp_flat_args_obj(b"{\"k\" 1}", 0).is_none());
    assert!(parse_mcp_flat_args_obj(b"{\"k\":1 x}", 0).is_none());
    assert_eq!(
        parse_mcp_flat_args_obj(b"{\"a\":1,\"b\":\"ok\"}", 0),
        Some((json!({"a": 1, "b": "ok"}), 16usize))
    );
    assert!(
        mcp_json_ping(&McpRpcId::U64(150))
            .starts_with(b"{\"jsonrpc\":\"2.0\",\"id\":150,\"result\":{}}")
    );
    assert!(
        mcp_json_ping(&McpRpcId::Str(Cow::Borrowed("abc")))
            .starts_with(b"{\"jsonrpc\":\"2.0\",\"id\":\"abc\",\"result\":{}}")
    );
    assert!(
        mcp_json_raw_result(&McpRpcId::U64(150), b"{}")
            .starts_with(b"{\"jsonrpc\":\"2.0\",\"id\":150,\"result\":{}}")
    );
    assert!(
        mcp_json_raw_result(&McpRpcId::Str(Cow::Borrowed("abc")), b"{}")
            .starts_with(b"{\"jsonrpc\":\"2.0\",\"id\":\"abc\",\"result\":{}}")
    );
    assert_eq!(
        parse_mcp_u64(b"18446744073709551615,", 0),
        Some((u64::MAX, 20usize))
    );
    assert!(parse_mcp_u64(b"18446744073709551615.5", 0).is_none());
    assert!(parse_mcp_u64(b"18446744073709551615e1", 0).is_none());
    assert!(parse_mcp_u64(b"18446744073709551615E1", 0).is_none());
    assert!(try_parse_mcp_request_fast(b"{\"unknown\":\"x\",\"method\":\"ping\"}").is_none());
    assert!(try_parse_mcp_request_fast(b"{\"member\":\"x\",\"method\":\"ping\"}").is_none());
    assert!(try_parse_mcp_request_fast(b"{\"prefix\":\"x\",\"method\":\"ping\"}").is_none());
    assert!(try_parse_mcp_request_fast(b"{\"xxxxxx\":\"x\",\"method\":\"ping\"}").is_none());
    assert!(try_parse_mcp_request_fast(b"{\"xx\":1,\"method\":\"ping\"}").is_none());
    let mut u128_hasher: McpU128Hasher = McpU128Hasher::default();
    u128_hasher.write(b"abc");
    assert_ne!(u128_hasher.finish(), 0u64);
}

#[tokio::test]
async fn test_mcp_large_registry_lookup_paths() {
    let mut reg: McpRegistry = McpRegistry::new();
    for idx in 0..18usize {
        reg.register_tool(
            McpTool {
                name: format!("t{idx}"),
                description: "d".to_owned(),
                input_schema: json!({}),
            },
            move |_: Value| async move { Ok(McpToolResult::text(format!("ok-{idx}"))) },
        );
        reg.register_resource(
            McpResource {
                uri: format!("urn:res:{idx}"),
                name: format!("r{idx}"),
                description: "rd".to_owned(),
                mime_type: "text/plain".to_owned(),
            },
            move |uri: String| async move {
                Ok(McpResourceContent {
                    uri,
                    mime_type: "text/plain".to_owned(),
                    text: "body".to_owned(),
                })
            },
        );
        reg.register_prompt(
            McpPrompt {
                name: format!("p{idx}"),
                description: "pd".to_owned(),
                arguments: Vec::new(),
            },
            move |_: Value| async move { Ok(json!({"idx": idx})) },
        );
    }
    let cfg: McpServerConfig = McpServerConfig::default();
    let out_t: McpDispatchOutcome = reg
        .handle_json_bytes(
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t17","arguments":{"a":1}}}"#,
            None,
            &cfg,
        )
        .await;
    assert!(matches!(out_t, McpDispatchOutcome::Response { .. }));
    let out_r: McpDispatchOutcome = reg
        .handle_json_bytes(
            br#"{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"urn:res:17"}}"#,
            None,
            &cfg,
        )
        .await;
    assert!(matches!(out_r, McpDispatchOutcome::Response { .. }));
    let out_p: McpDispatchOutcome = reg
        .handle_json_bytes(
            br#"{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":"p17","arguments":{}}}"#,
            None,
            &cfg,
        )
        .await;
    assert!(matches!(out_p, McpDispatchOutcome::Response { .. }));
    let mut small_long_reg: McpRegistry = McpRegistry::new();
    let long_tool_name: String = "t".repeat(70);
    let long_res_uri: String = format!("urn:{}", "r".repeat(66));
    let long_prompt_name: String = "p".repeat(70);
    small_long_reg.register_tool(
        McpTool {
            name: "s1".to_owned(),
            description: "d".to_owned(),
            input_schema: json!({}),
        },
        |_: Value| async move { Ok(McpToolResult::text("ok")) },
    );
    small_long_reg.register_resource(
        McpResource {
            uri: "urn:s1".to_owned(),
            name: "r".to_owned(),
            description: "rd".to_owned(),
            mime_type: "text/plain".to_owned(),
        },
        |uri: String| async move {
            Ok(McpResourceContent {
                uri,
                mime_type: "text/plain".to_owned(),
                text: "body".to_owned(),
            })
        },
    );
    small_long_reg.register_prompt(
        McpPrompt {
            name: "p1".to_owned(),
            description: "pd".to_owned(),
            arguments: Vec::new(),
        },
        |_: Value| async move { Ok(json!({"ok": true})) },
    );
    small_long_reg.register_tool(
        McpTool {
            name: long_tool_name.clone(),
            description: "d".to_owned(),
            input_schema: json!({}),
        },
        |_: Value| async move { Ok(McpToolResult::text("ok")) },
    );
    small_long_reg.register_resource(
        McpResource {
            uri: long_res_uri.clone(),
            name: "r".to_owned(),
            description: "rd".to_owned(),
            mime_type: "text/plain".to_owned(),
        },
        |uri: String| async move {
            Ok(McpResourceContent {
                uri,
                mime_type: "text/plain".to_owned(),
                text: "body".to_owned(),
            })
        },
    );
    small_long_reg.register_prompt(
        McpPrompt {
            name: long_prompt_name.clone(),
            description: "pd".to_owned(),
            arguments: Vec::new(),
        },
        |_: Value| async move { Ok(json!({"ok": true})) },
    );
    let miss_tool_name: String = "x".repeat(70);
    let miss_res_uri: String = format!("urn:{}", "x".repeat(66));
    let miss_prompt_name: String = "x".repeat(70);
    let req_t_hit: String = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"{long_tool_name}\"}}}}"
    );
    let req_t_miss: String = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"{miss_tool_name}\"}}}}"
    );
    let req_r_hit: String = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"resources/read\",\"params\":{{\"uri\":\"{long_res_uri}\"}}}}"
    );
    let req_r_miss: String = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"resources/read\",\"params\":{{\"uri\":\"{miss_res_uri}\"}}}}"
    );
    let req_p_hit: String = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"prompts/get\",\"params\":{{\"name\":\"{long_prompt_name}\"}}}}"
    );
    let req_p_miss: String = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"prompts/get\",\"params\":{{\"name\":\"{miss_prompt_name}\"}}}}"
    );
    assert!(matches!(
        small_long_reg
            .handle_json_bytes(req_t_hit.as_bytes(), None, &cfg)
            .await,
        McpDispatchOutcome::Response { .. }
    ));
    assert!(matches!(
        small_long_reg
            .handle_json_bytes(req_t_miss.as_bytes(), None, &cfg)
            .await,
        McpDispatchOutcome::Response { .. }
    ));
    assert!(matches!(
        small_long_reg
            .handle_json_bytes(req_r_hit.as_bytes(), None, &cfg)
            .await,
        McpDispatchOutcome::Response { .. }
    ));
    assert!(matches!(
        small_long_reg
            .handle_json_bytes(req_r_miss.as_bytes(), None, &cfg)
            .await,
        McpDispatchOutcome::Response { .. }
    ));
    assert!(matches!(
        small_long_reg
            .handle_json_bytes(req_p_hit.as_bytes(), None, &cfg)
            .await,
        McpDispatchOutcome::Response { .. }
    ));
    assert!(matches!(
        small_long_reg
            .handle_json_bytes(req_p_miss.as_bytes(), None, &cfg)
            .await,
        McpDispatchOutcome::Response { .. }
    ));
}
